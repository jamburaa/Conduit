use crate::bootstrap::{ProxyState, SessionControlCommand};
use conduit_shield::BlacklistReason;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tracing::{error, info, warn};

/// Runs the interactive terminal console for built-in administrative commands.
pub async fn run_console(state: Arc<ProxyState>) {
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut shutdown_rx = state.subscribe_shutdown();

    info!("Console ready. Type 'help' for available commands.");

    loop {
        tokio::select! {
            biased;

            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }

            line_res = lines.next_line() => {
                match line_res {
                    Ok(Some(line)) => {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            execute_command(&state, trimmed).await;
                        }
                    }
                    Ok(None) => {
                        // EOF reached (e.g., running detached without an interactive TTY)
                        break;
                    }
                    Err(e) => {
                        warn!("Console input error: {}", e);
                        break;
                    }
                }
            }
        }
    }
}

async fn execute_command(state: &ProxyState, input: &str) {
    let mut parts = input.splitn(2, char::is_whitespace);
    let cmd = parts.next().unwrap_or("").to_ascii_lowercase();
    let arg = parts.next().map(str::trim).unwrap_or("");

    match cmd.as_str() {
        "help" | "?" => {
            info!("Available Conduit commands:");
            info!("  status              - Show proxy uptime, players, shield, and plugin summary");
            info!("  list                - List all currently connected players");
            info!("  plugins             - List loaded WebAssembly plugins");
            info!("  reload              - Reload all .wasm plugins from the plugins directory");
            info!("  shield              - Inspect Anti-Bot & DDoS shield telemetry");
            info!("  ban <ip>            - Temporarily block an IP address in memory");
            info!("  unban <ip>          - Remove an IP address from the in-memory blacklist");
            info!("  kick <user> [msg]   - Disconnect a connected player");
            info!("  alert <message>     - Broadcast a message to all connected players");
            info!("  stop                - Gracefully shut down the proxy");
        }

        "status" | "info" => {
            let uptime_secs = state.started_at.elapsed().as_secs();
            let hours = uptime_secs / 3600;
            let mins = (uptime_secs % 3600) / 60;
            let secs = uptime_secs % 60;

            let snap = state.shield.detector.snapshot();
            let (verified_count, banned_count) = state.shield.cache.counts();
            let plugin_count = state.plugins.list_plugins().await.len();

            info!(
                "Conduit v{} | Uptime: {:02}h {:02}m {:02}s | Players: {}/{}",
                env!("CARGO_PKG_VERSION"),
                hours,
                mins,
                secs,
                state.online_count(),
                state.config.proxy.max_players
            );
            info!(
                "Forwarding: {} | Backends: {} | Wasm Plugins: {}",
                state.forwarding.mode_name(),
                state.config.servers.len(),
                plugin_count
            );
            info!(
                "Shield: {} (Under Attack: {}, CPS: {}/{}, Verified: {}, Banned: {})",
                if state.shield.is_enabled() { "enabled" } else { "disabled" },
                snap.under_attack,
                snap.current_cps,
                snap.threshold_cps,
                verified_count,
                banned_count
            );
        }

        "list" | "players" => {
            let count = state.online_count();
            if count == 0 {
                info!("No players are currently connected.");
                return;
            }

            info!("Connected players ({}):", count);
            for entry in state.players.iter() {
                let s = &entry.value().session;
                info!(
                    "  - {} ({}) | IP: {} | Proto: {} | Server: {}",
                    s.username(),
                    s.uuid(),
                    s.remote_addr.ip(),
                    s.protocol_version,
                    s.current_server.as_deref().unwrap_or("connecting")
                );
            }
        }

        "plugins" => {
            let list = state.plugins.list_plugins().await;
            if list.is_empty() {
                info!("No WebAssembly plugins are currently loaded.");
                return;
            }

            info!("Loaded Wasm plugins ({}):", list.len());
            for meta in list {
                let author = meta.author.as_deref().unwrap_or("unknown");
                let desc = meta.description.as_deref().unwrap_or("");
                if desc.is_empty() {
                    info!("  - {} v{} (by {})", meta.name, meta.version, author);
                } else {
                    info!("  - {} v{} (by {}): {}", meta.name, meta.version, author, desc);
                }
            }
        }

        "reload" => match state.plugins.reload_all().await {
            Ok(count) => info!("Reloaded {} WebAssembly plugin(s).", count),
            Err(e) => error!("Failed to reload plugins: {}", e),
        },

        "shield" => {
            let snap = state.shield.detector.snapshot();
            let (verified_count, banned_count) = state.shield.cache.counts();
            info!(
                "Shield Telemetry -> Enabled: {} | Under Attack: {} | Current CPS: {} | Peak CPS: {} | Threshold: {} | Cooldown: {}s | Verified Cache: {} | Banned IPs: {}",
                state.shield.is_enabled(),
                snap.under_attack,
                snap.current_cps,
                snap.peak_cps,
                snap.threshold_cps,
                snap.cooldown_remaining_secs,
                verified_count,
                banned_count
            );
        }

        "ban" => {
            let Ok(ip) = arg.parse::<IpAddr>() else {
                warn!("Usage: ban <ip-address>");
                return;
            };
            state.shield.cache.blacklist_ip(ip, BlacklistReason::Manual);
            info!("Temporarily blacklisted IP {} in memory.", ip);
        }

        "unban" => {
            let Ok(ip) = arg.parse::<IpAddr>() else {
                warn!("Usage: unban <ip-address>");
                return;
            };
            if state.shield.cache.unblacklist_ip(ip) {
                info!("Removed IP {} from the blacklist.", ip);
            } else {
                info!("IP {} was not in the blacklist.", ip);
            }
        }

        "kick" => {
            if arg.is_empty() {
                warn!("Usage: kick <player> [reason]");
                return;
            }
            let mut kick_parts = arg.splitn(2, char::is_whitespace);
            let target_name = kick_parts.next().unwrap_or("");
            let reason = kick_parts
                .next()
                .map(str::trim)
                .filter(|r| !r.is_empty())
                .unwrap_or("&cKicked by an administrator.");

            if let Some(player) = state.find_player_by_name(target_name) {
                let _ = player
                    .control_tx
                    .send(SessionControlCommand::Kick(reason.to_string()));
                info!("Kicked player '{}'.", player.session.username());
            } else {
                warn!("Player '{}' is not online.", target_name);
            }
        }

        "alert" | "broadcast" => {
            if arg.is_empty() {
                warn!("Usage: alert <message>");
                return;
            }
            let mut sent = 0usize;
            for entry in state.players.iter() {
                if entry
                    .value()
                    .control_tx
                    .send(SessionControlCommand::SendMessage(arg.to_string()))
                    .is_ok()
                {
                    sent += 1;
                }
            }
            info!("Broadcast message sent to {} player(s).", sent);
        }

        "stop" | "end" | "shutdown" => {
            info!("Initiating graceful shutdown...");
            let _ = state.shutdown_tx.send(true);
        }

        _ => {
            warn!("Unknown command '{}'. Type 'help' for available commands.", cmd);
        }
    }
}