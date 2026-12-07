use crate::bootstrap::ProxyState;
use crate::session;
use conduit_core::{ConduitError, Result};
use conduit_shield::{BlacklistReason, InitialProbe, RateLimitDecision};
use socket2::SockRef;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tracing::{debug, error, info, warn};

/// 12-byte binary signature identifying HAProxy PROXY protocol v2 headers.
const PROXY_V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// Maximum time allowed for an upstream reverse proxy to transmit its PROXY protocol header.
const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(3);

/// Binds the primary TCP socket and accepts incoming Minecraft client connections until shutdown.
pub async fn run_listener(state: Arc<ProxyState>) -> Result<()> {
    let bind_addr: SocketAddr = state
        .config
        .proxy
        .bind
        .parse()
        .map_err(|e| ConduitError::Config(format!("Invalid bind address: {}", e)))?;

    let listener = TcpListener::bind(bind_addr).await?;
    info!("Listening for connections on {}", bind_addr);

    let mut shutdown_rx = state.subscribe_shutdown();

    loop {
        tokio::select! {
            biased;

            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("Listener on {} shutting down", bind_addr);
                    break;
                }
            }

            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, peer_addr)) => {
                        let state_clone = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_accepted_socket(state_clone, stream, peer_addr).await;
                        });
                    }
                    Err(e) => {
                        error!("Failed to accept incoming TCP connection: {}", e);
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
        }
    }

    Ok(())
}

async fn handle_accepted_socket(
    state: Arc<ProxyState>,
    mut stream: TcpStream,
    peer_addr: SocketAddr,
) {
    // Configure low-latency TCP options and socket buffer sizes
    configure_tcp_socket(&stream, &state);

    // 1. Resolve true client address (supports HAProxy PROXY protocol v1/v2 if enabled)
    let client_addr = if state.config.proxy.proxy_protocol {
        match parse_haproxy_header(&mut stream, peer_addr).await {
            Ok(addr) => addr,
            Err(e) => {
                debug!(
                    "Dropped connection from {} due to invalid PROXY protocol header: {}",
                    peer_addr, e
                );
                return;
            }
        }
    } else {
        peer_addr
    };

    let client_ip = client_addr.ip();

    // 2. Immediately drop temporarily blacklisted IPs before allocating protocol buffers
    if state.shield.is_enabled() && !state.shield.ratelimiter.is_whitelisted(client_ip) {
        if let Some(reason) = state.shield.cache.is_blacklisted(client_ip) {
            if state.config.logging.log_blocked_attacks {
                debug!(
                    "Dropped blacklisted IP {} ({})",
                    client_ip, reason
                );
            }
            return;
        }
    }

    // 3. Enforce global CPS ceiling and per-IP concurrent connection limits
    let permit = match state.shield.ratelimiter.try_acquire_connection(client_ip) {
        Ok(permit) => permit,
        Err(decision) => {
            if state.config.logging.log_blocked_attacks {
                debug!(
                    "Rate-limited connection from {} ({:?})",
                    client_ip, decision
                );
            }
            if matches!(decision, RateLimitDecision::IpBurstExceeded) {
                state
                    .shield
                    .cache
                    .blacklist_ip(client_ip, BlacklistReason::RateLimitAbuse);
            }
            return;
        }
    };

    // 4. Zero-allocation stack peek to filter HTTP/TLS scanners and malformed handshakes
    let probe = match state.shield.guard.inspect_initial_stream(&stream).await {
        Ok(probe) => probe,
        Err(e) => {
            if state.config.logging.log_blocked_attacks {
                debug!(
                    "Shield rejected raw TCP stream from {}: {}",
                    client_ip, e
                );
            }
            if matches!(e, ConduitError::Shield(_))
                && !state.shield.ratelimiter.is_whitelisted(client_ip)
            {
                state
                    .shield
                    .cache
                    .blacklist_ip(client_ip, BlacklistReason::MalformedPacket);
            }
            return;
        }
    };

    // Drain legacy pre-1.7 0xFE server list pings cleanly without spawning a full session
    if matches!(probe, InitialProbe::LegacyPing) {
        let _ = state.shield.ratelimiter.check_ping(client_ip);
        conduit_shield::RawTcpGuard::drain_legacy_ping(&mut stream).await;
        return;
    }

    // 5. Hand off to the full protocol session state machine (holds `permit` until disconnect)
    session::handle_connection(state, stream, client_addr, permit).await;
}

fn configure_tcp_socket(stream: &TcpStream, state: &ProxyState) {
    let net_cfg = &state.config.proxy.network;
    let _ = stream.set_nodelay(net_cfg.tcp_nodelay);

    let sock_ref = SockRef::from(stream);
    if net_cfg.buffer_size > 0 {
        let _ = sock_ref.set_recv_buffer_size(net_cfg.buffer_size);
        let _ = sock_ref.set_send_buffer_size(net_cfg.buffer_size);
    }
}

/// Parses an HAProxy PROXY protocol v1 (text) or v2 (binary) header from `stream`
/// without over-reading into the subsequent Minecraft Handshake frame.
async fn parse_haproxy_header(stream: &mut TcpStream, fallback: SocketAddr) -> Result<SocketAddr> {
    let mut prefix = [0u8; 12];
    timeout(PROXY_HEADER_TIMEOUT, stream.read_exact(&mut prefix))
        .await
        .map_err(|_| ConduitError::Timeout)?
        .map_err(ConduitError::Io)?;

    // Check for PROXY protocol v2 binary signature
    if prefix == PROXY_V2_SIGNATURE {
        let mut header_tail = [0u8; 4];
        timeout(PROXY_HEADER_TIMEOUT, stream.read_exact(&mut header_tail))
            .await
            .map_err(|_| ConduitError::Timeout)?
            .map_err(ConduitError::Io)?;

        let ver_cmd = header_tail[0];
        let version = ver_cmd >> 4;
        let command = ver_cmd & 0x0F;
        if version != 2 {
            return Err(ConduitError::Protocol(format!(
                "Unsupported PROXY v2 version: {}",
                version
            )));
        }

        let family_proto = header_tail[1];
        let addr_len = u16::from_be_bytes([header_tail[2], header_tail[3]]) as usize;
        if addr_len > 512 {
            return Err(ConduitError::Protocol(
                "Oversized PROXY v2 address block".into(),
            ));
        }

        let mut addr_buf = vec![0u8; addr_len];
        if addr_len > 0 {
            timeout(PROXY_HEADER_TIMEOUT, stream.read_exact(&mut addr_buf))
                .await
                .map_err(|_| ConduitError::Timeout)?
                .map_err(ConduitError::Io)?;
        }

        // Command 0x00 = LOCAL (e.g. health check from proxy itself)
        if command == 0x00 {
            return Ok(fallback);
        }

        if command != 0x01 {
            return Err(ConduitError::Protocol(format!(
                "Unsupported PROXY v2 command: {:#x}",
                command
            )));
        }

        return match family_proto {
            // AF_INET + STREAM (TCPv4): 4B src_ip + 4B dst_ip + 2B src_port + 2B dst_port = 12B
            0x11 if addr_buf.len() >= 12 => {
                let ip = Ipv4Addr::new(addr_buf[0], addr_buf[1], addr_buf[2], addr_buf[3]);
                let port = u16::from_be_bytes([addr_buf[8], addr_buf[9]]);
                Ok(SocketAddr::new(IpAddr::V4(ip), port))
            }
            // AF_INET6 + STREAM (TCPv6): 16B src_ip + 16B dst_ip + 2B src_port + 2B dst_port = 36B
            0x21 if addr_buf.len() >= 36 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&addr_buf[0..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([addr_buf[32], addr_buf[33]]);
                Ok(SocketAddr::new(IpAddr::V6(ip), port))
            }
            // AF_UNSPEC (UNSPEC): preserve socket address
            0x00 => Ok(fallback),
            other => Err(ConduitError::Protocol(format!(
                "Unsupported PROXY v2 address family/protocol: {:#x}",
                other
            ))),
        };
    }

    // Otherwise check for PROXY protocol v1 ASCII header starting with "PROXY "
    if !prefix.starts_with(b"PROXY ") {
        return Err(ConduitError::Protocol(
            "Missing PROXY protocol v1/v2 signature".into(),
        ));
    }

    let mut line_bytes = Vec::with_capacity(108);
    line_bytes.extend_from_slice(&prefix);

    let mut single = [0u8; 1];
    while line_bytes.len() < 108 {
        timeout(PROXY_HEADER_TIMEOUT, stream.read_exact(&mut single))
            .await
            .map_err(|_| ConduitError::Timeout)?
            .map_err(ConduitError::Io)?;

        line_bytes.push(single[0]);
        if single[0] == b'\n' {
            break;
        }
    }

    let line = std::str::from_utf8(&line_bytes)
        .map_err(|_| ConduitError::Protocol("Invalid UTF-8 in PROXY v1 header".into()))?;

    let trimmed = line
        .strip_suffix("\r\n")
        .ok_or_else(|| ConduitError::Protocol("PROXY v1 header missing CRLF".into()))?;

    // Format: "PROXY TCP4 <src_ip> <dst_ip> <src_port> <dst_port>" or "PROXY UNKNOWN"
    let parts: Vec<&str> = trimmed.split(' ').collect();
    if parts.get(1) == Some(&"UNKNOWN") {
        return Ok(fallback);
    }

    if parts.len() != 6 || (parts[1] != "TCP4" && parts[1] != "TCP6") {
        return Err(ConduitError::Protocol(format!(
            "Malformed PROXY v1 header: '{}'",
            trimmed
        )));
    }

    let src_ip: IpAddr = parts[2]
        .parse()
        .map_err(|_| ConduitError::Protocol("Invalid source IP in PROXY v1 header".into()))?;
    let src_port: u16 = parts[4]
        .parse()
        .map_err(|_| ConduitError::Protocol("Invalid source port in PROXY v1 header".into()))?;

    let _ = warn_if_family_mismatch(parts[1], src_ip);
    Ok(SocketAddr::new(src_ip, src_port))
}

#[inline]
fn warn_if_family_mismatch(proto: &str, ip: IpAddr) -> bool {
    let mismatch = (proto == "TCP4" && !ip.is_ipv4()) || (proto == "TCP6" && !ip.is_ipv6());
    if mismatch {
        warn!("PROXY v1 protocol '{}' mismatched IP '{}'", proto, ip);
    }
    mismatch
}