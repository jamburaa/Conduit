use crate::bootstrap::ProxyState;
use conduit_core::{ConduitError, GameProfile, Result};
use conduit_crypto::BackendHandshakeAction;
use conduit_crypto::ForwardingContext;
use conduit_protocol::framing::{PacketReader, PacketWriter};
use conduit_protocol::packets::handshake::{HandshakePacket, NextState};
use conduit_protocol::packets::login::{
    LoginDisconnectPacket, LoginPluginRequestPacket, LoginPluginResponsePacket, LoginStartPacket,
    LoginSuccessPacket, SetCompressionPacket,
};
use conduit_protocol::varint::read_varint_slice;
use std::net::IpAddr;
use std::time::Duration;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tracing::{debug, warn};

/// Maximum time allowed to establish a TCP connection and complete login with a backend server.
const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Active, authenticated backend server connection ready for bidirectional packet relay.
pub struct BackendConnection {
    pub server_name: String,
    pub login_success_packet: Vec<u8>,
    pub reader: PacketReader<OwnedReadHalf>,
    pub writer: PacketWriter<OwnedWriteHalf>,
}

/// Resolves the initial backend server name for a player using configured `forced_hosts`
/// or falling back to `routing.default_server`.
pub fn resolve_initial_server(state: &ProxyState, virtual_host: &str) -> String {
    let normalized = virtual_host.trim_end_matches('.').to_ascii_lowercase();

    if !normalized.is_empty() {
        if let Some(mapped) = state.config.routing.forced_hosts.get(&normalized) {
            return mapped.clone();
        }
        for (host, target) in &state.config.routing.forced_hosts {
            if host.to_ascii_lowercase() == normalized {
                return target.clone();
            }
        }
    }

    state.config.routing.default_server.clone()
}

/// Attempts to connect to `primary_server`, automatically trying `routing.fallback_servers`
/// in order if the primary backend is unreachable.
pub async fn connect_with_fallbacks(
    state: &ProxyState,
    primary_server: &str,
    original_host: &str,
    server_port: u16,
    client_ip: IpAddr,
    protocol_version: i32,
    profile: &GameProfile,
) -> Result<BackendConnection> {
    let mut candidates = Vec::with_capacity(1 + state.config.routing.fallback_servers.len());
    candidates.push(primary_server.to_string());

    for fallback in &state.config.routing.fallback_servers {
        if !candidates
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(fallback))
        {
            candidates.push(fallback.clone());
        }
    }

    let mut last_error: Option<ConduitError> = None;

    for server_name in candidates {
        let Some(server_addr) = state.config.resolve_server(&server_name).cloned() else {
            warn!("Routing skipped unknown backend server '{}'", server_name);
            continue;
        };

        match connect_single_backend(
            state,
            &server_name,
            &server_addr,
            original_host,
            server_port,
            client_ip,
            protocol_version,
            profile,
        )
        .await
        {
            Ok(conn) => return Ok(conn),
            Err(err) => {
                warn!(
                    "Failed to route player '{}' to backend '{}' ({}): {}",
                    profile.name, server_name, server_addr, err
                );
                last_error = Some(err);
            }
        }
    }

    Err(last_error.unwrap_or_else(|| {
        ConduitError::Routing("No available backend servers could be reached".into())
    }))
}

/// Connects to a specific backend server and executes the configured player forwarding handshake.
#[allow(clippy::too_many_arguments)]
pub async fn connect_single_backend(
    state: &ProxyState,
    server_name: &str,
    server_addr: &str,
    original_host: &str,
    server_port: u16,
    client_ip: IpAddr,
    protocol_version: i32,
    profile: &GameProfile,
) -> Result<BackendConnection> {
    let stream = timeout(BACKEND_CONNECT_TIMEOUT, TcpStream::connect(server_addr))
        .await
        .map_err(|_| ConduitError::Timeout)?
        .map_err(|e| {
            ConduitError::Routing(format!(
                "Could not connect to backend '{}' ({}): {}",
                server_name, server_addr, e
            ))
        })?;

    let _ = stream.set_nodelay(state.config.proxy.network.tcp_nodelay);
    let (read_half, write_half) = stream.into_split();

    let mut reader = PacketReader::new(read_half);
    let mut writer = PacketWriter::new(write_half);

    let fwd_ctx = ForwardingContext {
        original_host,
        client_ip,
        protocol_version,
        profile,
    };

    // 1. Send Handshake (0x00) with forwarding-encoded server_address
    let forwarded_address = state.forwarding.build_handshake_address(&fwd_ctx)?;
    let handshake = HandshakePacket {
        protocol_version,
        server_address: forwarded_address,
        server_port,
        next_state: NextState::Login,
    };
    writer.write_packet(&handshake.encode()?).await?;

    // 2. Send LoginStart (0x00)
    let login_start = LoginStartPacket {
        username: profile.name.clone(),
        player_uuid: Some(profile.id),
    };
    writer
        .write_packet(&login_start.encode(protocol_version)?)
        .await?;

    // 3. Process backend Login responses until LoginSuccess (0x02)
    let login_success_packet = timeout(BACKEND_CONNECT_TIMEOUT, async {
        loop {
            let raw_pkt = reader.read_packet().await?;
            let mut cursor = 0;
            let packet_id = read_varint_slice(&raw_pkt, &mut cursor)?;

            match packet_id {
                LoginDisconnectPacket::PACKET_ID => {
                    let reason = String::from_utf8_lossy(&raw_pkt[cursor..]).to_string();
                    return Err(ConduitError::Routing(format!(
                        "Backend '{}' disconnected player during login: {}",
                        server_name, reason
                    )));
                }
                0x01 => {
                    return Err(ConduitError::Routing(format!(
                        "Backend '{}' requested encryption (online-mode=true). \
                         Set online-mode=false in backend server.properties.",
                        server_name
                    )));
                }
                SetCompressionPacket::PACKET_ID => {
                    let comp = SetCompressionPacket::decode(&raw_pkt)?;
                    reader.set_compression(comp.threshold);
                    writer.set_compression(comp.threshold, state.config.compression.level);
                }
                LoginPluginRequestPacket::PACKET_ID => {
                    let req = LoginPluginRequestPacket::decode(&raw_pkt)?;
                    let action = state.forwarding.handle_login_plugin_request(
                        &req.channel,
                        &req.data,
                        &fwd_ctx,
                    )?;

                    let response = match action {
                        BackendHandshakeAction::Respond(signed_data) => {
                            LoginPluginResponsePacket::understood(req.message_id, signed_data)
                        }
                        BackendHandshakeAction::Ignore => {
                            LoginPluginResponsePacket::not_understood(req.message_id)
                        }
                    };
                    writer.write_packet(&response.encode()).await?;
                }
                LoginSuccessPacket::PACKET_ID => {
                    let success = LoginSuccessPacket::decode(&raw_pkt, protocol_version)?;
                    debug!(
                        "Backend '{}' accepted player '{}' ({}) via '{}' forwarding",
                        server_name,
                        success.profile.name,
                        success.profile.id,
                        state.forwarding.mode_name()
                    );
                    return Ok(raw_pkt);
                }
                other => {
                    return Err(ConduitError::Protocol(format!(
                        "Unexpected backend login packet ID {:#x} from '{}'",
                        other, server_name
                    )));
                }
            }
        }
    })
    .await
    .map_err(|_| ConduitError::Timeout)??;

    Ok(BackendConnection {
        server_name: server_name.to_string(),
        login_success_packet,
        reader,
        writer,
    })
}
