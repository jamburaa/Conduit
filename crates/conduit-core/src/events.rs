use crate::player::PlayerSession;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Events dispatched across internal subsystems and WebAssembly plugins.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload")]
pub enum ProxyEvent {
    /// Triggered when a client requests server list status (MOTD).
    ServerListPing {
        remote_addr: SocketAddr,
        protocol_version: i32,
        virtual_host: String,
    },

    /// Triggered after handshake and shield checks, before backend routing.
    PreLogin {
        username: String,
        remote_addr: SocketAddr,
        protocol_version: i32,
        virtual_host: String,
    },

    /// Triggered once authentication completes and a session is established.
    PostLogin {
        session: PlayerSession,
    },

    /// Triggered before connecting or transferring a player to a backend server.
    ServerConnect {
        session: PlayerSession,
        target_server: String,
        previous_server: Option<String>,
    },

    /// Triggered after a player successfully connects to a backend server.
    ServerConnected {
        session: PlayerSession,
        server: String,
    },

    /// Triggered when a backend server kicks a connected player.
    ServerKick {
        session: PlayerSession,
        from_server: String,
        reason: String,
    },

    /// Triggered when a player disconnects from the proxy.
    PlayerDisconnect {
        session: PlayerSession,
        reason: Option<String>,
    },

    /// Triggered when the shield enters "Under Attack" mode due to a traffic spike.
    AttackDetected {
        current_cps: u32,
        threshold_cps: u32,
    },

    /// Triggered when traffic returns to normal and "Under Attack" mode ends.
    AttackMitigated {
        duration_seconds: u64,
    },

    /// Triggered when an IP address is blocked by the built-in shield.
    BotBlocked {
        remote_addr: SocketAddr,
        reason: String,
    },
}

/// Action returned by plugins or interceptors after inspecting an event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action")]
pub enum EventOutcome {
    /// Allow the proxy to continue normal processing.
    Continue,

    /// Cancel the action and optionally disconnect/notify the player with a reason.
    Cancel { reason: Option<String> },

    /// Override the destination backend server (valid for PreLogin / ServerConnect).
    Redirect { target_server: String },
}

impl Default for EventOutcome {
    fn default() -> Self {
        Self::Continue
    }
}