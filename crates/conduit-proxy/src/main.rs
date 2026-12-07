mod bootstrap;
mod console;
mod listener;
mod router;
mod session;
mod tunnel;

use bootstrap::{ProxyState, SessionControlCommand};
use conduit_core::{ProxyEvent, Result};
use conduit_shield::AttackTransition;
use conduit_wasm::PluginHostCommand;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;
use tracing::info;

#[tokio::main]
async fn main() {
    if let Err(err) = run().await {
        eprintln!("Fatal Conduit error: {}", err);
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    // 1. Bootstrap directories, config.toml, logging, secrets, shield, and Wasm plugins
    let (state, _log_guard) = bootstrap::initialize_proxy().await?;

    // 2. Spawn background shield maintenance & attack-cooldown monitor
    spawn_maintenance_task(Arc::clone(&state));

    // 3. Spawn Wasm plugin host command processor (messages, kicks, transfers, broadcasts)
    if let Some(cmd_rx) = state.plugins.take_command_receiver().await {
        spawn_plugin_command_task(Arc::clone(&state), cmd_rx);
    }

    // 4. Spawn OS termination signal listener (Ctrl+C / SIGTERM)
    spawn_signal_listener(Arc::clone(&state));

    // 5. Spawn interactive terminal console
    let console_state = Arc::clone(&state);
    tokio::spawn(async move {
        console::run_console(console_state).await;
    });

    // 6. Run primary multi-threaded TCP listener until shutdown
    listener::run_listener(Arc::clone(&state)).await?;

    // 7. Give active player tunnels a brief moment to flush disconnect notices
    if state.online_count() > 0 {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    info!("Conduit shutdown complete.");
    Ok(())
}

fn spawn_maintenance_task(state: Arc<ProxyState>) {
    tokio::spawn(async move {
        let mut shutdown_rx = state.subscribe_shutdown();
        let mut tick_interval = tokio::time::interval(Duration::from_secs(1));
        let mut ticks: u64 = 0;

        loop {
            tokio::select! {
                biased;

                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }

                _ = tick_interval.tick() => {
                    ticks = ticks.wrapping_add(1);

                    // Evaluate Under Attack cooldown expiration every second
                    if let Some(AttackTransition::Mitigated { duration_seconds }) =
                        state.shield.detector.tick()
                    {
                        info!(
                            "Traffic normalized; Under Attack mode ended after {}s.",
                            duration_seconds
                        );
                        let _ = state
                            .plugins
                            .dispatch_event(&ProxyEvent::AttackMitigated { duration_seconds })
                            .await;
                    }

                    // Purge expired IP bans, verified player entries, and stale rate windows every 30s
                    if ticks % 30 == 0 {
                        state.shield.purge_expired();
                    }
                }
            }
        }
    });
}

fn spawn_plugin_command_task(
    state: Arc<ProxyState>,
    mut cmd_rx: UnboundedReceiver<PluginHostCommand>,
) {
    tokio::spawn(async move {
        let mut shutdown_rx = state.subscribe_shutdown();

        loop {
            tokio::select! {
                biased;

                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }

                Some(cmd) = cmd_rx.recv() => {
                    match cmd {
                        PluginHostCommand::SendMessage { player_uuid, message } => {
                            if let Some(player) = state.players.get(&player_uuid) {
                                let _ = player
                                    .control_tx
                                    .send(SessionControlCommand::SendMessage(message));
                            }
                        }
                        PluginHostCommand::KickPlayer { player_uuid, reason } => {
                            if let Some(player) = state.players.get(&player_uuid) {
                                let _ = player
                                    .control_tx
                                    .send(SessionControlCommand::Kick(reason));
                            }
                        }
                        PluginHostCommand::TransferPlayer { player_uuid, target_server } => {
                            if let Some(player) = state.players.get(&player_uuid) {
                                let _ = player
                                    .control_tx
                                    .send(SessionControlCommand::TransferServer(target_server));
                            }
                        }
                        PluginHostCommand::Broadcast { message } => {
                            for entry in state.players.iter() {
                                let _ = entry
                                    .value()
                                    .control_tx
                                    .send(SessionControlCommand::SendMessage(message.clone()));
                            }
                        }
                    }
                }
            }
        }
    });
}

fn spawn_signal_listener(state: Arc<ProxyState>) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            use tracing::error;

            let mut sigterm = match signal(SignalKind::terminate()) {
                Ok(s) => s,
                Err(e) => {
                    error!("Failed to register SIGTERM handler: {}", e);
                    return;
                }
            };

            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("Received SIGINT (Ctrl+C), shutting down...");
                }
                _ = sigterm.recv() => {
                    info!("Received SIGTERM, shutting down...");
                }
            }
        }

        #[cfg(not(unix))]
        {
            if let Ok(()) = tokio::signal::ctrl_c().await {
                info!("Received Ctrl+C, shutting down...");
            }
        }

        let _ = state.shutdown_tx.send(true);
    });
}
