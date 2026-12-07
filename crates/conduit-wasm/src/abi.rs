use crate::engine::PluginState;
use conduit_core::{ConduitError, Result};
use tracing::{debug, error, info, warn};
use uuid::Uuid;
use wasmtime::{Caller, Linker};

/// Maximum string byte length a Wasm plugin may pass across the host boundary.
const MAX_HOST_STRING_BYTES: usize = 65_536;

/// Asynchronous actions requested by sandboxed Wasm plugins for execution on the proxy.
#[derive(Debug, Clone)]
pub enum PluginHostCommand {
    /// Send a chat message to a connected player.
    SendMessage { player_uuid: Uuid, message: String },
    /// Disconnect a connected player with a custom reason.
    KickPlayer { player_uuid: Uuid, reason: String },
    /// Transfer a connected player to another registered backend server.
    TransferPlayer {
        player_uuid: Uuid,
        target_server: String,
    },
    /// Broadcast a chat message to all connected players on the proxy.
    Broadcast { message: String },
}

/// Registers all host functions under the `"conduit"` Wasm import namespace.
pub fn register_host_functions(linker: &mut Linker<PluginState>) -> Result<()> {
    // conduit::host_log(level: i32, msg_ptr: i32, msg_len: i32)
    linker
        .func_wrap(
            "conduit",
            "host_log",
            |mut caller: Caller<'_, PluginState>, level: i32, ptr: i32, len: i32| {
                let Some(msg) = read_guest_str(&mut caller, ptr, len) else {
                    return;
                };
                let plugin = &caller.data().plugin_name;
                match level {
                    0 => error!("[{}] {}", plugin, msg),
                    1 => warn!("[{}] {}", plugin, msg),
                    2 => info!("[{}] {}", plugin, msg),
                    _ => debug!("[{}] {}", plugin, msg),
                }
            },
        )
        .map_err(|e| ConduitError::Plugin(format!("Failed to bind host_log: {}", e)))?;

    // conduit::host_send_message(uuid_ptr, uuid_len, msg_ptr, msg_len) -> i32
    linker
        .func_wrap(
            "conduit",
            "host_send_message",
            |mut caller: Caller<'_, PluginState>,
             uuid_ptr: i32,
             uuid_len: i32,
             msg_ptr: i32,
             msg_len: i32|
             -> i32 {
                let Some(uuid_str) = read_guest_str(&mut caller, uuid_ptr, uuid_len) else {
                    return -1;
                };
                let Ok(player_uuid) = Uuid::parse_str(uuid_str.trim()) else {
                    return -2;
                };
                let Some(message) = read_guest_str(&mut caller, msg_ptr, msg_len) else {
                    return -3;
                };

                if caller
                    .data()
                    .command_tx
                    .send(PluginHostCommand::SendMessage {
                        player_uuid,
                        message,
                    })
                    .is_err()
                {
                    return -4;
                }
                0
            },
        )
        .map_err(|e| ConduitError::Plugin(format!("Failed to bind host_send_message: {}", e)))?;

    // conduit::host_kick_player(uuid_ptr, uuid_len, reason_ptr, reason_len) -> i32
    linker
        .func_wrap(
            "conduit",
            "host_kick_player",
            |mut caller: Caller<'_, PluginState>,
             uuid_ptr: i32,
             uuid_len: i32,
             reason_ptr: i32,
             reason_len: i32|
             -> i32 {
                let Some(uuid_str) = read_guest_str(&mut caller, uuid_ptr, uuid_len) else {
                    return -1;
                };
                let Ok(player_uuid) = Uuid::parse_str(uuid_str.trim()) else {
                    return -2;
                };
                let Some(reason) = read_guest_str(&mut caller, reason_ptr, reason_len) else {
                    return -3;
                };

                if caller
                    .data()
                    .command_tx
                    .send(PluginHostCommand::KickPlayer {
                        player_uuid,
                        reason,
                    })
                    .is_err()
                {
                    return -4;
                }
                0
            },
        )
        .map_err(|e| ConduitError::Plugin(format!("Failed to bind host_kick_player: {}", e)))?;

    // conduit::host_transfer_player(uuid_ptr, uuid_len, server_ptr, server_len) -> i32
    linker
        .func_wrap(
            "conduit",
            "host_transfer_player",
            |mut caller: Caller<'_, PluginState>,
             uuid_ptr: i32,
             uuid_len: i32,
             server_ptr: i32,
             server_len: i32|
             -> i32 {
                let Some(uuid_str) = read_guest_str(&mut caller, uuid_ptr, uuid_len) else {
                    return -1;
                };
                let Ok(player_uuid) = Uuid::parse_str(uuid_str.trim()) else {
                    return -2;
                };
                let Some(target_server) = read_guest_str(&mut caller, server_ptr, server_len)
                else {
                    return -3;
                };

                if caller
                    .data()
                    .command_tx
                    .send(PluginHostCommand::TransferPlayer {
                        player_uuid,
                        target_server,
                    })
                    .is_err()
                {
                    return -4;
                }
                0
            },
        )
        .map_err(|e| {
            ConduitError::Plugin(format!("Failed to bind host_transfer_player: {}", e))
        })?;

    // conduit::host_broadcast(msg_ptr, msg_len) -> i32
    linker
        .func_wrap(
            "conduit",
            "host_broadcast",
            |mut caller: Caller<'_, PluginState>, msg_ptr: i32, msg_len: i32| -> i32 {
                let Some(message) = read_guest_str(&mut caller, msg_ptr, msg_len) else {
                    return -1;
                };

                if caller
                    .data()
                    .command_tx
                    .send(PluginHostCommand::Broadcast { message })
                    .is_err()
                {
                    return -2;
                }
                0
            },
        )
        .map_err(|e| ConduitError::Plugin(format!("Failed to bind host_broadcast: {}", e)))?;

    Ok(())
}

/// Safely reads a UTF-8 string slice from the guest module's exported linear `"memory"`.
fn read_guest_str(caller: &mut Caller<'_, PluginState>, ptr: i32, len: i32) -> Option<String> {
    if ptr < 0 || len < 0 {
        return None;
    }
    let start = ptr as usize;
    let byte_len = len as usize;
    if byte_len > MAX_HOST_STRING_BYTES {
        return None;
    }

    let memory = caller.get_export("memory")?.into_memory()?;
    let data = memory.data(&*caller);
    let end = start.checked_add(byte_len)?;
    if end > data.len() {
        return None;
    }

    std::str::from_utf8(&data[start..end])
        .ok()
        .map(ToString::to_string)
}