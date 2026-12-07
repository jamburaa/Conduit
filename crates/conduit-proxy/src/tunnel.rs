use crate::bootstrap::{ProxyState, SessionControlCommand};
use crate::router::BackendConnection;
use conduit_core::{ConduitConfig, PlayerSession};
use conduit_protocol::framing::{PacketReader, PacketWriter};
use conduit_protocol::packets::play::{PlayDisconnectPacket, ServerChatMessagePacket};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::Mutex;
use tokio::time::timeout;
use tracing::debug;

/// Runs the bidirectional packet relay between an authenticated client and its backend server,
/// while handling live control commands (chat messages, kicks, shutdown) concurrently.
pub async fn run_proxy_tunnel(
    state: Arc<ProxyState>,
    session: PlayerSession,
    mut client_reader: PacketReader<OwnedReadHalf>,
    client_writer: PacketWriter<OwnedWriteHalf>,
    backend: BackendConnection,
    mut control_rx: UnboundedReceiver<SessionControlCommand>,
) -> Option<String> {
    let BackendConnection {
        server_name,
        reader: mut backend_reader,
        writer: mut backend_writer,
        ..
    } = backend;

    let idle_timeout = Duration::from_secs(state.config.proxy.network.timeout_seconds.max(10));
    let protocol_version = session.protocol_version;
    let username = session.username().to_string();
    let mut shutdown_rx = state.subscribe_shutdown();

    let client_writer = Arc::new(Mutex::new(client_writer));

    // Task 1: Client -> Backend unidirectional relay
    let c2b_username = username.clone();
    let c2b_server = server_name.clone();
    let c2b_client_writer = Arc::clone(&client_writer);
    let mut c2b_task = tokio::spawn(async move {
        loop {
            match timeout(idle_timeout, client_reader.read_packet()).await {
                Ok(Ok(packet)) => {
                    if let Err(e) = backend_writer.write_packet(&packet).await {
                        debug!(
                            "Backend write closed for '{}' on '{}': {}",
                            c2b_username, c2b_server, e
                        );
                        return "Lost connection to backend server".to_string();
                    }
                }
                Ok(Err(e)) => {
                    debug!("Client stream ended for '{}': {}", c2b_username, e);
                    return "Disconnected".to_string();
                }
                Err(_) => {
                    debug!(
                        "Client '{}' timed out after {}s of inactivity",
                        c2b_username,
                        idle_timeout.as_secs()
                    );
                    let msg = ConduitConfig::translate_colors("&cTimed out.");
                    let mut writer = c2b_client_writer.lock().await;
                    let _ = send_client_kick(&mut writer, protocol_version, &msg).await;
                    return "Timed out".to_string();
                }
            }
        }
    });

    // Task 2: Backend -> Client unidirectional relay
    let b2c_username = username.clone();
    let b2c_server = server_name.clone();
    let b2c_offline_msg = state.config.messages.server_offline.clone();
    let b2c_client_writer = Arc::clone(&client_writer);
    let mut b2c_task = tokio::spawn(async move {
        loop {
            match timeout(idle_timeout, backend_reader.read_packet()).await {
                Ok(Ok(packet)) => {
                    let mut writer = b2c_client_writer.lock().await;
                    if let Err(e) = writer.write_packet(&packet).await {
                        debug!("Client write closed for '{}': {}", b2c_username, e);
                        return "Client disconnected".to_string();
                    }
                }
                Ok(Err(e)) => {
                    debug!(
                        "Backend '{}' closed connection for '{}': {}",
                        b2c_server, b2c_username, e
                    );
                    let msg = ConduitConfig::translate_colors(&b2c_offline_msg);
                    let mut writer = b2c_client_writer.lock().await;
                    let _ = send_client_kick(&mut writer, protocol_version, &msg).await;
                    return format!("Backend '{}' closed connection", b2c_server);
                }
                Err(_) => {
                    debug!("Backend '{}' timed out for '{}'", b2c_server, b2c_username);
                    let msg = ConduitConfig::translate_colors(&b2c_offline_msg);
                    let mut writer = b2c_client_writer.lock().await;
                    let _ = send_client_kick(&mut writer, protocol_version, &msg).await;
                    return format!("Backend '{}' timed out", b2c_server);
                }
            }
        }
    });

    // Control loop: monitors relay tasks, plugin/console commands, and proxy shutdown
    let disconnect_reason = loop {
        tokio::select! {
            res = &mut c2b_task => {
                b2c_task.abort();
                break res.unwrap_or_else(|_| "Disconnected".into());
            }
            res = &mut b2c_task => {
                c2b_task.abort();
                break res.unwrap_or_else(|_| format!("Backend '{}' closed connection", server_name));
            }
            Some(cmd) = control_rx.recv() => {
                match cmd {
                    SessionControlCommand::SendMessage(raw_msg) => {
                        let formatted = ConduitConfig::translate_colors(&raw_msg);
                        if let Ok(chat_pkt) = ServerChatMessagePacket::new(formatted, false).encode(protocol_version) {
                            let mut writer = client_writer.lock().await;
                            let _ = writer.write_packet(&chat_pkt).await;
                        }
                    }
                    SessionControlCommand::Kick(raw_reason) => {
                        let formatted = ConduitConfig::translate_colors(&raw_reason);
                        {
                            let mut writer = client_writer.lock().await;
                            let _ = send_client_kick(&mut writer, protocol_version, &formatted).await;
                        }
                        c2b_task.abort();
                        b2c_task.abort();
                        break formatted;
                    }
                    SessionControlCommand::TransferServer(target_server) => {
                        let notice = ConduitConfig::translate_colors(
                            &state.config.messages.connecting.replace("{server}", &target_server)
                        );
                        if let Ok(chat_pkt) = ServerChatMessagePacket::new(notice, false).encode(protocol_version) {
                            let mut writer = client_writer.lock().await;
                            let _ = writer.write_packet(&chat_pkt).await;
                        }
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    let msg = ConduitConfig::translate_colors("&cProxy server is restarting. Please reconnect shortly.");
                    {
                        let mut writer = client_writer.lock().await;
                        let _ = send_client_kick(&mut writer, protocol_version, &msg).await;
                    }
                    c2b_task.abort();
                    b2c_task.abort();
                    break "Proxy shutdown".into();
                }
            }
        }
    };

    Some(disconnect_reason)
}

async fn send_client_kick(
    writer: &mut PacketWriter<OwnedWriteHalf>,
    protocol_version: i32,
    formatted_reason: &str,
) -> conduit_core::Result<()> {
    let pkt = PlayDisconnectPacket::new(formatted_reason).encode(protocol_version)?;
    writer.write_packet(&pkt).await
}
