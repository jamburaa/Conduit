use crate::bootstrap::{ConnectedPlayer, ProxyState};
use crate::router::{connect_with_fallbacks, resolve_initial_server};
use crate::tunnel::run_proxy_tunnel;
use conduit_core::events::EventOutcome;
use conduit_core::{ConduitConfig, ConduitError, PlayerSession, ProxyEvent, Result};
use conduit_protocol::framing::{PacketReader, PacketWriter};
use conduit_protocol::packets::handshake::{HandshakePacket, NextState};
use conduit_protocol::packets::login::{
    EncryptionRequestPacket, EncryptionResponsePacket, LoginDisconnectPacket, LoginStartPacket,
    SetCompressionPacket,
};
use conduit_protocol::packets::status::{
    PingRequestPacket, PongResponsePacket, ServerStatus, StatusRequestPacket, StatusResponsePacket,
};
use conduit_protocol::MojangAuthenticator;
use conduit_shield::{
    ActiveConnectionPermit, AttackTransition, BlacklistReason, LimboOutcome, RateLimitDecision,
};
use rand::{rngs::OsRng, RngCore};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{debug, info, warn};

/// Maximum time allowed for the initial Handshake + Status/Login negotiation phase.
const HANDSHAKE_PHASE_TIMEOUT: Duration = Duration::from_secs(10);

/// Drives an accepted client TCP socket through Handshake, Status Ping, Authentication,
/// Micro-Limbo verification, Backend Routing, and bidirectional Play proxying.
pub async fn handle_connection(
    state: Arc<ProxyState>,
    stream: TcpStream,
    client_addr: SocketAddr,
    _permit: ActiveConnectionPermit,
) {
    let (read_half, write_half) = stream.into_split();
    let mut reader = PacketReader::new(read_half);
    let mut writer = PacketWriter::new(write_half);

    // 1. Read and decode the initial Handshake packet (0x00)
    let handshake = match timeout(HANDSHAKE_PHASE_TIMEOUT, reader.read_packet()).await {
        Ok(Ok(raw)) => match HandshakePacket::decode(&raw) {
            Ok(hs) => hs,
            Err(e) => {
                debug!("Malformed handshake from {}: {}", client_addr, e);
                return;
            }
        },
        Ok(Err(ConduitError::ConnectionClosed)) => return,
        Ok(Err(e)) => {
            debug!("Read error during handshake from {}: {}", client_addr, e);
            return;
        }
        Err(_) => {
            debug!("Handshake timed out for {}", client_addr);
            return;
        }
    };

    let virtual_host = handshake.clean_virtual_host();
    let protocol_version = handshake.protocol_version;

    match handshake.next_state {
        NextState::Status => {
            handle_status_ping(
                &state,
                &mut reader,
                &mut writer,
                client_addr,
                protocol_version,
                &virtual_host,
            )
            .await;
        }
        NextState::Login | NextState::Transfer => {
            handle_login_flow(
                state,
                reader,
                writer,
                client_addr,
                handshake.server_address,
                handshake.server_port,
                virtual_host,
                protocol_version,
            )
            .await;
        }
    }
}

async fn handle_status_ping<R, W>(
    state: &ProxyState,
    reader: &mut PacketReader<R>,
    writer: &mut PacketWriter<W>,
    client_addr: SocketAddr,
    protocol_version: i32,
    virtual_host: &str,
) where
    R: tokio::io::AsyncReadExt + Unpin,
    W: tokio::io::AsyncWriteExt + Unpin,
{
    if state.shield.ratelimiter.check_ping(client_addr.ip()) != RateLimitDecision::Allowed {
        debug!("Dropped ping flood from {}", client_addr.ip());
        return;
    }

    // Dispatch ServerListPing event to Wasm plugins
    if let EventOutcome::Cancel { .. } = state
        .plugins
        .dispatch_event(&ProxyEvent::ServerListPing {
            remote_addr: client_addr,
            protocol_version,
            virtual_host: virtual_host.to_string(),
        })
        .await
    {
        return;
    }

    // Read StatusRequest (0x00)
    let Ok(Ok(req_raw)) = timeout(HANDSHAKE_PHASE_TIMEOUT, reader.read_packet()).await else {
        return;
    };
    if StatusRequestPacket::decode(&req_raw).is_err() {
        return;
    }

    let motd = ConduitConfig::translate_colors(&state.config.proxy.motd);
    let status = ServerStatus::new(
        "Conduit",
        protocol_version,
        state.config.proxy.max_players,
        state.online_count() as i32,
        motd,
        state.favicon.clone(),
    );

    let Ok(resp_pkt) = StatusResponsePacket::from_status(&status).and_then(|p| p.encode()) else {
        return;
    };
    if writer.write_packet(&resp_pkt).await.is_err() {
        return;
    }

    // Optional PingRequest (0x01) -> PongResponse (0x01)
    if let Ok(Ok(ping_raw)) = timeout(Duration::from_secs(5), reader.read_packet()).await {
        if let Ok(ping) = PingRequestPacket::decode(&ping_raw) {
            let pong = PongResponsePacket::new(ping.timestamp).encode();
            let _ = writer.write_packet(&pong).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_login_flow(
    state: Arc<ProxyState>,
    mut reader: PacketReader<tokio::net::tcp::OwnedReadHalf>,
    mut writer: PacketWriter<OwnedWriteHalf>,
    client_addr: SocketAddr,
    raw_server_address: String,
    server_port: u16,
    virtual_host: String,
    protocol_version: i32,
) {
    let client_ip = client_addr.ip();

    // Record login attempt in the adaptive attack detector
    if let Some(AttackTransition::Started {
        current_cps,
        threshold_cps,
    }) = state.shield.detector.record_login_attempt()
    {
        warn!(
            "High login velocity detected ({} CPS >= {} threshold). Engaging Under Attack mode!",
            current_cps, threshold_cps
        );
        let _ = state
            .plugins
            .dispatch_event(&ProxyEvent::AttackDetected {
                current_cps,
                threshold_cps,
            })
            .await;
    }

    // 1. Read LoginStart (0x00)
    let login_start = match timeout(HANDSHAKE_PHASE_TIMEOUT, reader.read_packet()).await {
        Ok(Ok(raw)) => match LoginStartPacket::decode(&raw, protocol_version) {
            Ok(pkt) => pkt,
            Err(e) => {
                debug!("Invalid LoginStart from {}: {}", client_addr, e);
                let msg = ConduitConfig::translate_colors(&state.config.messages.invalid_protocol);
                let _ = send_login_disconnect(&mut writer, &msg).await;
                return;
            }
        },
        _ => return,
    };

    // 2. Dispatch PreLogin event to Wasm plugins
    let mut overridden_server: Option<String> = None;
    match state
        .plugins
        .dispatch_event(&ProxyEvent::PreLogin {
            username: login_start.username.clone(),
            remote_addr: client_addr,
            protocol_version,
            virtual_host: virtual_host.clone(),
        })
        .await
    {
        EventOutcome::Continue => {}
        EventOutcome::Cancel { reason } => {
            let msg = ConduitConfig::translate_colors(
                reason
                    .as_deref()
                    .unwrap_or(&state.config.messages.verification_failed),
            );
            let _ = send_login_disconnect(&mut writer, &msg).await;
            return;
        }
        EventOutcome::Redirect { target_server } => {
            overridden_server = Some(target_server);
        }
    }

    // 3. Enforce max_players ceiling
    if state.online_count() >= state.config.proxy.max_players.max(0) as usize {
        let msg = ConduitConfig::translate_colors(&state.config.messages.server_full);
        let _ = send_login_disconnect(&mut writer, &msg).await;
        return;
    }

    // 4. Authenticate with Mojang (online_mode = true) or generate offline UUID (online_mode = false)
    let profile = if state.config.proxy.online_mode {
        match authenticate_online_player(
            &state,
            &mut reader,
            &mut writer,
            &login_start.username,
            protocol_version,
        )
        .await
        {
            Ok(p) => p,
            Err(e) => {
                debug!(
                    "Online authentication failed for '{}' ({}): {}",
                    login_start.username, client_ip, e
                );
                let msg =
                    ConduitConfig::translate_colors(&state.config.messages.mojang_auth_failed);
                let _ = send_login_disconnect(&mut writer, &msg).await;
                return;
            }
        }
    } else {
        MojangAuthenticator::offline_profile(&login_start.username)
    };

    // 5. Reject duplicate active sessions for the same UUID
    if state.players.contains_key(&profile.id) {
        let msg = ConduitConfig::translate_colors(&state.config.messages.already_connected);
        let _ = send_login_disconnect(&mut writer, &msg).await;
        return;
    }

    // 6. Enable Zlib compression if configured
    let threshold = state.config.compression.threshold;
    if threshold >= 0 {
        let comp_pkt = SetCompressionPacket::new(threshold).encode();
        if writer.write_packet(&comp_pkt).await.is_err() {
            return;
        }
        reader.set_compression(threshold);
        writer.set_compression(threshold, state.config.compression.level);
    }

    // 7. Run Void Micro-Limbo verification if required by shield policy
    if state
        .shield
        .requires_limbo_verification(client_ip, &profile.name)
    {
        match state
            .shield
            .limbo
            .verify_client(
                &mut reader,
                &mut writer,
                &profile,
                protocol_version,
                &virtual_host,
                server_port,
            )
            .await
        {
            LimboOutcome::Verified {
                client_brand,
                latency_ms,
                auto_transferred,
            } => {
                state
                    .shield
                    .cache
                    .mark_player_verified(client_ip, &profile.name);
                info!(
                    "Verified player '{}' ({}) in Micro-Limbo (brand={:?}, rtt={}ms, auto_transfer={})",
                    profile.name, client_ip, client_brand, latency_ms, auto_transferred
                );
                // Client is either auto-reconnecting (1.20.5+) or reconnecting after verification
                return;
            }
            LimboOutcome::Failed { reason, blacklist } => {
                if state.config.logging.log_blocked_attacks {
                    warn!(
                        "Blocked unverified connection '{}' ({}): {}",
                        profile.name, client_ip, reason
                    );
                }
                if blacklist {
                    state
                        .shield
                        .cache
                        .blacklist_ip(client_ip, BlacklistReason::LimboVerificationFailed);
                }
                let _ = state
                    .plugins
                    .dispatch_event(&ProxyEvent::BotBlocked {
                        remote_addr: client_addr,
                        reason,
                    })
                    .await;
                return;
            }
        }
    }

    // 8. Build PlayerSession and dispatch PostLogin event
    let mut session = PlayerSession::new(
        profile.clone(),
        client_addr,
        virtual_host.clone(),
        protocol_version,
        state.config.proxy.online_mode,
    );

    if let EventOutcome::Cancel { reason } = state
        .plugins
        .dispatch_event(&ProxyEvent::PostLogin {
            session: session.clone(),
        })
        .await
    {
        let msg = ConduitConfig::translate_colors(
            reason
                .as_deref()
                .unwrap_or(&state.config.messages.verification_failed),
        );
        let _ = send_login_disconnect(&mut writer, &msg).await;
        return;
    }

    // 9. Determine target backend server and dispatch ServerConnect event
    let mut target_server =
        overridden_server.unwrap_or_else(|| resolve_initial_server(&state, &virtual_host));

    match state
        .plugins
        .dispatch_event(&ProxyEvent::ServerConnect {
            session: session.clone(),
            target_server: target_server.clone(),
            previous_server: None,
        })
        .await
    {
        EventOutcome::Continue => {}
        EventOutcome::Redirect {
            target_server: new_target,
        } => {
            target_server = new_target;
        }
        EventOutcome::Cancel { reason } => {
            let msg = ConduitConfig::translate_colors(
                reason
                    .as_deref()
                    .unwrap_or(&state.config.messages.server_offline),
            );
            let _ = send_login_disconnect(&mut writer, &msg).await;
            return;
        }
    }

    // 10. Connect to backend server (with automatic fallback chain)
    let backend = match connect_with_fallbacks(
        &state,
        &target_server,
        &raw_server_address,
        server_port,
        client_ip,
        protocol_version,
        &profile,
    )
    .await
    {
        Ok(conn) => conn,
        Err(_) => {
            let msg = ConduitConfig::translate_colors(&state.config.messages.no_fallback);
            let _ = send_login_disconnect(&mut writer, &msg).await;
            return;
        }
    };

    let connected_server_name = backend.server_name.clone();
    session.current_server = Some(connected_server_name.clone());

    // 11. Complete Login phase with client by forwarding the backend's exact LoginSuccess (0x02) packet
    if writer
        .write_packet(&backend.login_success_packet)
        .await
        .is_err()
    {
        return;
    }

    // Register player in active global session map
    let (control_tx, control_rx) = mpsc::unbounded_channel();
    state.players.insert(
        profile.id,
        ConnectedPlayer {
            session: session.clone(),
            control_tx,
        },
    );

    if state.config.logging.log_connections {
        info!(
            "{} ({}) connected -> [{}]",
            session.username(),
            client_ip,
            connected_server_name
        );
    }

    let _ = state
        .plugins
        .dispatch_event(&ProxyEvent::ServerConnected {
            session: session.clone(),
            server: connected_server_name.clone(),
        })
        .await;

    // 12. Relay packets bidirectionally until disconnect or shutdown
    let disconnect_reason = run_proxy_tunnel(
        Arc::clone(&state),
        session.clone(),
        reader,
        writer,
        backend,
        control_rx,
    )
    .await;

    // 13. Cleanup player state and notify plugins
    state.players.remove(&profile.id);

    if state.config.logging.log_connections {
        info!(
            "{} ({}) disconnected ({})",
            session.username(),
            client_ip,
            disconnect_reason.as_deref().unwrap_or("closed")
        );
    }

    let _ = state
        .plugins
        .dispatch_event(&ProxyEvent::PlayerDisconnect {
            session,
            reason: disconnect_reason,
        })
        .await;
}

async fn authenticate_online_player<R, W>(
    state: &ProxyState,
    reader: &mut PacketReader<R>,
    writer: &mut PacketWriter<W>,
    username: &str,
    protocol_version: i32,
) -> Result<conduit_core::GameProfile>
where
    R: tokio::io::AsyncReadExt + Unpin,
    W: tokio::io::AsyncWriteExt + Unpin,
{
    let mut verify_token = [0u8; 4];
    OsRng.fill_bytes(&mut verify_token);

    let enc_req = EncryptionRequestPacket::new(
        state.rsa_keypair.public_key_der().to_vec(),
        verify_token.to_vec(),
        true,
    )
    .encode(protocol_version)?;

    writer.write_packet(&enc_req).await?;

    let resp_raw = timeout(HANDSHAKE_PHASE_TIMEOUT, reader.read_packet())
        .await
        .map_err(|_| ConduitError::Timeout)??;

    let enc_resp = EncryptionResponsePacket::decode(&resp_raw, protocol_version)?;

    let decrypted_token = state.rsa_keypair.decrypt_pkcs1(&enc_resp.verify_token)?;
    if decrypted_token.as_slice() != verify_token {
        return Err(ConduitError::Auth(
            "Verify token mismatch during encryption handshake".into(),
        ));
    }

    let decrypted_secret = state.rsa_keypair.decrypt_pkcs1(&enc_resp.shared_secret)?;
    let shared_secret: [u8; 16] = decrypted_secret.try_into().map_err(|_| {
        ConduitError::Auth("Invalid AES shared secret length (expected 16 bytes)".into())
    })?;

    reader.enable_encryption(&shared_secret);
    writer.enable_encryption(&shared_secret);

    let server_hash = state.rsa_keypair.compute_server_hash("", &shared_secret);
    state
        .mojang
        .verify_session(username, &server_hash, None)
        .await
}

async fn send_login_disconnect(
    writer: &mut PacketWriter<OwnedWriteHalf>,
    formatted_message: &str,
) -> Result<()> {
    let pkt = LoginDisconnectPacket::from_legacy_text(formatted_message)?.encode()?;
    writer.write_packet(&pkt).await
}
