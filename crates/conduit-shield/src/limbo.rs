use conduit_core::{ConduitConfig, GameProfile, Result, ShieldConfig};
use conduit_protocol::framing::{PacketReader, PacketWriter};
use conduit_protocol::packets::login::{LoginDisconnectPacket, LoginSuccessPacket};
use conduit_protocol::packets::play::{
    ClientBrandPacket, KeepAlivePacket, PlayDisconnectPacket, PlayerPositionPacket,
    ServerChatMessagePacket,
};
use conduit_protocol::varint::{read_string_slice, read_varint_slice, write_string, write_varint};
use rand::{rngs::OsRng, Rng};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tracing::debug;

/// Result of running a client through Conduit's built-in Void Micro-Limbo verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimboOutcome {
    /// Client passed all enabled checks and is cached as trusted.
    Verified {
        client_brand: Option<String>,
        latency_ms: u64,
        auto_transferred: bool,
    },
    /// Client failed verification or timed out.
    Failed { reason: String, blacklist: bool },
}

/// Ultra-lightweight (~2 KB) virtual Void Micro-Limbo for automated bot verification.
///
/// - **Minecraft 1.20.2+ (protocol >= 764):** Performs verification cleanly inside the
///   Configuration phase (validating client brand, client settings, and cryptographic
///   `KeepAlive` round-trip timing). On 1.20.5+, issues an automatic `Transfer` packet
///   so the client reconnects seamlessly with zero user interaction.
/// - **Minecraft 1.8 – 1.20.1 (protocol < 764):** Spawns the client into a minimal void
///   world and verifies gravity physics fall (`y` delta), client brand, and `KeepAlive`.
pub struct MicroLimbo {
    config: Arc<ShieldConfig>,
}

impl MicroLimbo {
    pub fn new(config: Arc<ShieldConfig>) -> Self {
        Self { config }
    }

    /// Executes the verification sequence on an authenticated Login-state stream.
    pub async fn verify_client<R, W>(
        &self,
        reader: &mut PacketReader<R>,
        writer: &mut PacketWriter<W>,
        profile: &GameProfile,
        protocol_version: i32,
        virtual_host: &str,
        server_port: u16,
    ) -> LimboOutcome
    where
        R: AsyncReadExt + Unpin,
        W: AsyncWriteExt + Unpin,
    {
        let budget = Duration::from_millis(self.config.limbo.timeout_ms.max(500));

        match timeout(
            budget,
            self.run_verification(
                reader,
                writer,
                profile,
                protocol_version,
                virtual_host,
                server_port,
            ),
        )
        .await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => {
                debug!(
                    "Micro-Limbo protocol error for '{}': {}",
                    profile.name, err
                );
                LimboOutcome::Failed {
                    reason: format!("Protocol error during verification: {}", err),
                    blacklist: true,
                }
            }
            Err(_) => {
                let kick_msg = ConduitConfig::translate_colors(
                    "&cConnection verification timed out. Please reconnect.",
                );
                let _ = Self::send_play_disconnect(writer, protocol_version, &kick_msg).await;
                LimboOutcome::Failed {
                    reason: "Micro-Limbo verification timed out".into(),
                    blacklist: true,
                }
            }
        }
    }

    async fn run_verification<R, W>(
        &self,
        reader: &mut PacketReader<R>,
        writer: &mut PacketWriter<W>,
        profile: &GameProfile,
        protocol_version: i32,
        virtual_host: &str,
        server_port: u16,
    ) -> Result<LimboOutcome>
    where
        R: AsyncReadExt + Unpin,
        W: AsyncWriteExt + Unpin,
    {
        // Step 1: Complete the Login phase by sending LoginSuccess (0x02)
        let success_pkt = LoginSuccessPacket::new(profile.clone()).encode(protocol_version)?;
        writer.write_packet(&success_pkt).await?;

        if protocol_version >= 764 {
            self.verify_configuration_state(
                reader,
                writer,
                profile,
                protocol_version,
                virtual_host,
                server_port,
            )
            .await
        } else {
            self.verify_legacy_play_state(reader, writer, profile, protocol_version)
                .await
        }
    }

    /// Verification path for Minecraft 1.20.2+ using the Configuration state.
    async fn verify_configuration_state<R, W>(
        &self,
        reader: &mut PacketReader<R>,
        writer: &mut PacketWriter<W>,
        profile: &GameProfile,
        protocol_version: i32,
        virtual_host: &str,
        server_port: u16,
    ) -> Result<LimboOutcome>
    where
        R: AsyncReadExt + Unpin,
        W: AsyncWriteExt + Unpin,
    {
        // Expect LoginAcknowledged (0x03 in Login state)
        let ack_raw = reader.read_packet().await?;
        let mut cursor = 0;
        let ack_id = read_varint_slice(&ack_raw, &mut cursor)?;
        if ack_id != 0x03 {
            return Ok(LimboOutcome::Failed {
                reason: format!("Expected LoginAcknowledged (0x03), got {:#x}", ack_id),
                blacklist: true,
            });
        }

        // Send a random cryptographic KeepAlive challenge in Configuration state
        let challenge_id: i64 = OsRng.gen();
        let sent_at = Instant::now();
        let ka_packet_id = if protocol_version >= 766 { 0x04 } else { 0x03 };
        let mut ka_buf = Vec::with_capacity(10);
        write_varint(&mut ka_buf, ka_packet_id);
        ka_buf.extend_from_slice(&challenge_id.to_be_bytes());
        writer.write_packet(&ka_buf).await?;

        let need_keep_alive = self.config.limbo.verify_keep_alive;
        let need_brand = self.config.limbo.verify_client_brand;

        let mut got_keep_alive = !need_keep_alive;
        let mut got_settings = false;
        let mut detected_brand: Option<String> = None;
        let mut latency_ms = 0u64;

        let sb_settings_id = 0x00;
        let sb_plugin_msg_id = if protocol_version >= 766 { 0x02 } else { 0x01 };
        let sb_keep_alive_id = if protocol_version >= 766 { 0x04 } else { 0x03 };

        while !(got_keep_alive && got_settings && (!need_brand || detected_brand.is_some())) {
            let pkt = reader.read_packet().await?;
            let mut c = 0;
            let pkt_id = read_varint_slice(&pkt, &mut c)?;

            if pkt_id == sb_settings_id {
                // Validate basic ClientInformation payload structure (locale string + view distance)
                let locale = read_string_slice(&pkt, &mut c, 32)?;
                if locale.is_empty() || c >= pkt.len() {
                    return Ok(LimboOutcome::Failed {
                        reason: "Malformed ClientInformation packet".into(),
                        blacklist: true,
                    });
                }
                got_settings = true;
            } else if pkt_id == sb_plugin_msg_id {
                let channel = read_string_slice(&pkt, &mut c, 256)?;
                if ClientBrandPacket::is_brand_channel(&channel) {
                    let brand_pkt = ClientBrandPacket::decode_brand_data(&pkt[c..])?;
                    if !is_plausible_client_brand(&brand_pkt.brand) {
                        return Ok(LimboOutcome::Failed {
                            reason: format!("Invalid client brand '{}'", brand_pkt.brand),
                            blacklist: true,
                        });
                    }
                    detected_brand = Some(brand_pkt.brand);
                }
            } else if pkt_id == sb_keep_alive_id {
                if pkt.len() < c + 8 {
                    return Ok(LimboOutcome::Failed {
                        reason: "Truncated Configuration KeepAlive response".into(),
                        blacklist: true,
                    });
                }
                let mut bytes = [0u8; 8];
                bytes.copy_from_slice(&pkt[c..c + 8]);
                let echoed_id = i64::from_be_bytes(bytes);
                if echoed_id != challenge_id {
                    return Ok(LimboOutcome::Failed {
                        reason: "Mismatched KeepAlive challenge token".into(),
                        blacklist: true,
                    });
                }
                latency_ms = sent_at.elapsed().as_millis() as u64;
                got_keep_alive = true;
            }
        }

        debug!(
            "Player '{}' passed Configuration Micro-Limbo (brand={:?}, rtt={}ms)",
            profile.name, detected_brand, latency_ms
        );

        // Minecraft 1.20.5+ (protocol >= 766) supports zero-click client transfer in Configuration state
        if protocol_version >= 766 && !virtual_host.is_empty() {
            let mut transfer_buf = Vec::with_capacity(virtual_host.len() + 8);
            write_varint(&mut transfer_buf, 0x0B); // Clientbound Transfer (Configuration)
            write_string(&mut transfer_buf, virtual_host)?;
            write_varint(&mut transfer_buf, server_port as i32);
            writer.write_packet(&transfer_buf).await?;

            return Ok(LimboOutcome::Verified {
                client_brand: detected_brand,
                latency_ms,
                auto_transferred: true,
            });
        }

        // Fallback for 1.20.2 - 1.20.4: clean disconnect prompting immediate reconnect
        let verified_msg = ConduitConfig::translate_colors(&self.config.limbo.verified_message);
        let disc_id = if protocol_version >= 766 { 0x02 } else { 0x01 };
        let mut disc_buf = Vec::with_capacity(verified_msg.len() + 16);
        write_varint(&mut disc_buf, disc_id);
        // NBT TAG_String (0x08) nameless root
        disc_buf.push(0x08);
        disc_buf.extend_from_slice(&(verified_msg.len() as u16).to_be_bytes());
        disc_buf.extend_from_slice(verified_msg.as_bytes());
        writer.write_packet(&disc_buf).await?;

        Ok(LimboOutcome::Verified {
            client_brand: detected_brand,
            latency_ms,
            auto_transferred: false,
        })
    }

    /// Verification path for Minecraft 1.8 – 1.20.1 using a minimal void Play world.
    async fn verify_legacy_play_state<R, W>(
        &self,
        reader: &mut PacketReader<R>,
        writer: &mut PacketWriter<W>,
        profile: &GameProfile,
        protocol_version: i32,
    ) -> Result<LimboOutcome>
    where
        R: AsyncReadExt + Unpin,
        W: AsyncWriteExt + Unpin,
    {
        // Spawn client into a minimal void world (1.8 - 1.15.2 direct wire layout; 1.16+ KeepAlive/Brand)
        if protocol_version < 735 {
            let join_pkt = build_legacy_join_game(protocol_version)?;
            writer.write_packet(&join_pkt).await?;

            let pos_pkt = build_legacy_position_look(protocol_version, 0.0, 128.0, 0.0);
            writer.write_packet(&pos_pkt).await?;
        }

        // Display clean status message in chat
        let checking_msg = ConduitConfig::translate_colors(&self.config.limbo.checking_message);
        if let Ok(chat_pkt) = ServerChatMessagePacket::new(&checking_msg, false).encode(protocol_version)
        {
            let _ = writer.write_packet(&chat_pkt).await;
        }

        // Send random KeepAlive challenge
        let challenge_id: i64 = OsRng.gen();
        let sent_at = Instant::now();
        let ka_pkt = KeepAlivePacket::new(challenge_id).encode_clientbound(protocol_version);
        writer.write_packet(&ka_pkt).await?;

        let need_keep_alive = self.config.limbo.verify_keep_alive;
        let need_brand = self.config.limbo.verify_client_brand;
        let need_gravity = self.config.limbo.verify_gravity && protocol_version < 735;

        let mut got_keep_alive = !need_keep_alive;
        let mut got_gravity = !need_gravity;
        let mut detected_brand: Option<String> = None;
        let mut latency_ms = 0u64;
        let mut last_y = 128.0f64;
        let mut fall_ticks = 0u8;

        while !(got_keep_alive && got_gravity && (!need_brand || detected_brand.is_some())) {
            let pkt = reader.read_packet().await?;
            let mut c = 0;
            let pkt_id = read_varint_slice(&pkt, &mut c)?;

            // Check KeepAlive response
            if is_legacy_keep_alive_id(protocol_version, pkt_id) {
                let parsed = KeepAlivePacket::decode_payload(&pkt[c..], protocol_version)?;
                if parsed.id != challenge_id {
                    return Ok(LimboOutcome::Failed {
                        reason: "Mismatched KeepAlive ID in Micro-Limbo".into(),
                        blacklist: true,
                    });
                }
                latency_ms = sent_at.elapsed().as_millis() as u64;
                got_keep_alive = true;
            }
            // Check Plugin Message for MC|Brand / minecraft:brand
            else if is_legacy_plugin_message_id(protocol_version, pkt_id) {
                if let Ok(channel) = read_string_slice(&pkt, &mut c, 256) {
                    if ClientBrandPacket::is_brand_channel(&channel) {
                        let brand_pkt = ClientBrandPacket::decode_brand_data(&pkt[c..])?;
                        if !is_plausible_client_brand(&brand_pkt.brand) {
                            return Ok(LimboOutcome::Failed {
                                reason: format!("Invalid client brand '{}'", brand_pkt.brand),
                                blacklist: true,
                            });
                        }
                        detected_brand = Some(brand_pkt.brand);
                    }
                }
            }
            // Check PlayerPosition / PlayerPositionAndLook gravity descent
            else if need_gravity && is_legacy_position_id(protocol_version, pkt_id) {
                if let Ok(pos) = PlayerPositionPacket::decode_xyz_flags(&pkt[c..]) {
                    if pos.y < last_y - 0.01 && !pos.on_ground {
                        fall_ticks += 1;
                        if fall_ticks >= 2 {
                            got_gravity = true;
                        }
                    } else if pos.y > last_y + 0.5 {
                        return Ok(LimboOutcome::Failed {
                            reason: "Client failed gravity physics check".into(),
                            blacklist: true,
                        });
                    }
                    last_y = pos.y;
                }
            }
        }

        debug!(
            "Player '{}' passed legacy Micro-Limbo (brand={:?}, rtt={}ms)",
            profile.name, detected_brand, latency_ms
        );

        let verified_msg = ConduitConfig::translate_colors(&self.config.limbo.verified_message);
        Self::send_play_disconnect(writer, protocol_version, &verified_msg).await?;

        Ok(LimboOutcome::Verified {
            client_brand: detected_brand,
            latency_ms,
            auto_transferred: false,
        })
    }

    async fn send_play_disconnect<W: AsyncWriteExt + Unpin>(
        writer: &mut PacketWriter<W>,
        protocol_version: i32,
        message: &str,
    ) -> Result<()> {
        if let Ok(pkt) = PlayDisconnectPacket::new(message).encode(protocol_version) {
            writer.write_packet(&pkt).await?;
        } else if let Ok(pkt) = LoginDisconnectPacket::from_legacy_text(message)
            .and_then(|p| p.encode())
        {
            writer.write_packet(&pkt).await?;
        }
        Ok(())
    }
}

fn is_plausible_client_brand(brand: &str) -> bool {
    let trimmed = brand.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && !trimmed.chars().any(|ch| ch.is_control())
}

fn is_legacy_keep_alive_id(protocol: i32, id: i32) -> bool {
    match protocol {
        ..=106 => id == 0x00,
        107..=334 => id == 0x0B,
        335..=389 => id == 0x0B,
        390..=471 => id == 0x0E,
        472..=572 => id == 0x0F,
        573..=734 => id == 0x0F,
        735..=754 => id == 0x10,
        755..=758 => id == 0x0F,
        759..=760 => id == 0x11,
        761 => id == 0x12,
        _ => id == 0x12,
    }
}

fn is_legacy_plugin_message_id(protocol: i32, id: i32) -> bool {
    match protocol {
        ..=106 => id == 0x17,
        107..=334 => id == 0x09,
        335..=389 => id == 0x09,
        390..=471 => id == 0x0A,
        472..=572 => id == 0x0B,
        573..=734 => id == 0x0B,
        735..=754 => id == 0x0B,
        755..=758 => id == 0x0A,
        759..=760 => id == 0x0C,
        761 => id == 0x0D,
        _ => id == 0x0D,
    }
}

fn is_legacy_position_id(protocol: i32, id: i32) -> bool {
    match protocol {
        ..=106 => id == 0x04 || id == 0x06,
        107..=334 => id == 0x0C || id == 0x0D,
        335..=389 => id == 0x0D || id == 0x0E,
        390..=471 => id == 0x10 || id == 0x11,
        472..=572 => id == 0x11 || id == 0x12,
        573..=734 => id == 0x11 || id == 0x12,
        _ => false,
    }
}

/// Builds a minimal void-world JoinGame (0x01 / 0x23 / 0x25 / 0x26) packet for 1.8 – 1.15.2.
fn build_legacy_join_game(protocol: i32) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(48);
    let packet_id = match protocol {
        ..=106 => 0x01,
        107..=389 => 0x23,
        390..=471 => 0x25,
        _ => 0x26,
    };

    write_varint(&mut buf, packet_id);
    buf.extend_from_slice(&1i32.to_be_bytes()); // Entity ID = 1
    buf.push(3); // Gamemode: Spectator (3) - prevents block interaction

    if protocol >= 108 {
        buf.extend_from_slice(&0i32.to_be_bytes()); // Dimension: Overworld (0)
    } else {
        buf.push(0); // Dimension byte (0)
    }

    if protocol >= 573 {
        // 1.15+ hashed seed
        buf.extend_from_slice(&0i64.to_be_bytes());
    }

    if protocol < 477 {
        buf.push(0); // Difficulty: Peaceful
    }

    buf.push(1); // Max players
    write_string(&mut buf, "flat")?; // Level type

    if protocol >= 477 {
        write_varint(&mut buf, 2); // View distance
    }

    buf.push(0); // Reduced debug info = false

    if protocol >= 573 {
        buf.push(1); // Enable respawn screen = true
    }

    Ok(buf)
}

/// Builds a minimal Synchronize Player Position packet to initiate client gravity ticks.
fn build_legacy_position_look(protocol: i32, x: f64, y: f64, z: f64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(42);
    let packet_id = match protocol {
        ..=106 => 0x08,
        107..=389 => 0x2F,
        390..=471 => 0x32,
        472..=572 => 0x35,
        _ => 0x36,
    };

    write_varint(&mut buf, packet_id);
    buf.extend_from_slice(&x.to_be_bytes());
    buf.extend_from_slice(&y.to_be_bytes());
    buf.extend_from_slice(&z.to_be_bytes());
    buf.extend_from_slice(&0.0f32.to_be_bytes()); // Yaw
    buf.extend_from_slice(&0.0f32.to_be_bytes()); // Pitch
    buf.push(0); // Absolute coordinates flags

    if protocol >= 107 {
        write_varint(&mut buf, 1); // Teleport ID
    }

    buf
}