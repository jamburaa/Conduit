use crate::abi::{register_host_functions, PluginHostCommand};
use conduit_core::events::EventOutcome;
use conduit_core::{ConduitError, ProxyEvent, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedSender;
use tracing::{debug, warn};
use wasmtime::{
    Config, Engine, Instance, Linker, Memory, Module, OptLevel, ResourceLimiter, Store, TypedFunc,
};

/// Maximum fuel units a single plugin lifecycle or event callback may consume per invocation.
/// Prevents a faulty or infinite-looping plugin from stalling proxy worker threads.
const DEFAULT_CALL_FUEL: u64 = 5_000_000;

/// Maximum fuel units permitted during initial plugin instantiation (`_start` / metadata query).
const STARTUP_FUEL: u64 = 20_000_000;

/// Metadata exported by a compiled `.wasm` plugin via `conduit_plugin_info`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginMetadata {
    pub name: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

fn default_version() -> String {
    "0.1.0".to_string()
}

/// Enforces hard linear memory and Wasm table caps per plugin instance.
pub struct PluginResourceLimiter {
    max_memory_bytes: usize,
    max_table_elements: usize,
}

impl PluginResourceLimiter {
    pub fn new(max_memory_mb: u64) -> Self {
        let clamped_mb = max_memory_mb.clamp(1, 1024) as usize;
        Self {
            max_memory_bytes: clamped_mb * 1024 * 1024,
            max_table_elements: 10_000,
        }
    }
}

impl ResourceLimiter for PluginResourceLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= self.max_memory_bytes)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        _maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(desired <= self.max_table_elements)
    }
}

/// Per-plugin isolated host state stored inside Wasmtime's `Store`.
pub struct PluginState {
    pub plugin_name: String,
    pub limiter: PluginResourceLimiter,
    pub command_tx: UnboundedSender<PluginHostCommand>,
}

/// Shared Wasmtime compilation engine configured with fuel metering and speed optimizations.
#[derive(Clone)]
pub struct WasmRuntime {
    engine: Arc<Engine>,
    max_memory_mb: u64,
}

impl WasmRuntime {
    pub fn new(max_memory_mb: u64) -> Result<Self> {
        let mut config = Config::new();
        config.consume_fuel(true);
        config.cranelift_opt_level(OptLevel::Speed);

        let engine = Engine::new(&config)
            .map_err(|e| ConduitError::Plugin(format!("Failed to initialize Wasm engine: {}", e)))?;

        Ok(Self {
            engine: Arc::new(engine),
            max_memory_mb,
        })
    }

    /// Compiles raw `.wasm` binary bytes into a validated Wasmtime `Module`.
    pub fn compile_module(&self, wasm_bytes: &[u8]) -> Result<Module> {
        Module::new(&self.engine, wasm_bytes)
            .map_err(|e| ConduitError::Plugin(format!("Failed to compile Wasm module: {}", e)))
    }

    /// Instantiates a compiled Wasm module inside a memory- and CPU-bounded sandbox.
    pub fn instantiate(
        &self,
        fallback_name: &str,
        module: &Module,
        command_tx: UnboundedSender<PluginHostCommand>,
    ) -> Result<WasmPluginInstance> {
        let state = PluginState {
            plugin_name: fallback_name.to_string(),
            limiter: PluginResourceLimiter::new(self.max_memory_mb),
            command_tx,
        };

        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limiter);
        store
            .set_fuel(STARTUP_FUEL)
            .map_err(|e| ConduitError::Plugin(format!("Failed to set Wasm startup fuel: {}", e)))?;

        let mut linker = Linker::new(&self.engine);
        register_host_functions(&mut linker)?;

        let instance = linker
            .instantiate(&mut store, module)
            .map_err(|e| ConduitError::Plugin(format!("Failed to instantiate plugin: {}", e)))?;

        let memory = instance.get_memory(&mut store, "memory").ok_or_else(|| {
            ConduitError::Plugin("Plugin module does not export linear 'memory'".into())
        })?;

        let alloc_fn = instance
            .get_typed_func::<i32, i32>(&mut store, "conduit_alloc")
            .ok();
        let dealloc_fn = instance
            .get_typed_func::<(i32, i32), ()>(&mut store, "conduit_dealloc")
            .ok();
        let on_event_fn = instance
            .get_typed_func::<(i32, i32), i64>(&mut store, "conduit_on_event")
            .ok();

        let mut plugin = WasmPluginInstance {
            metadata: PluginMetadata {
                name: fallback_name.to_string(),
                version: default_version(),
                author: None,
                description: None,
            },
            store,
            instance,
            memory,
            alloc_fn,
            dealloc_fn,
            on_event_fn,
        };

        // Query optional plugin metadata and update the logger name
        if let Some(meta) = plugin.query_metadata()? {
            plugin.store.data_mut().plugin_name = meta.name.clone();
            plugin.metadata = meta;
        }

        plugin.on_enable()?;
        Ok(plugin)
    }
}

/// Live, sandboxed instance of a single `.wasm` plugin.
pub struct WasmPluginInstance {
    metadata: PluginMetadata,
    store: Store<PluginState>,
    instance: Instance,
    memory: Memory,
    alloc_fn: Option<TypedFunc<i32, i32>>,
    dealloc_fn: Option<TypedFunc<(i32, i32), ()>>,
    on_event_fn: Option<TypedFunc<(i32, i32), i64>>,
}

impl WasmPluginInstance {
    #[inline]
    pub fn metadata(&self) -> &PluginMetadata {
        &self.metadata
    }

    /// Invokes the plugin's optional `conduit_on_enable` lifecycle callback.
    pub fn on_enable(&mut self) -> Result<()> {
        if let Ok(func) = self
            .instance
            .get_typed_func::<(), ()>(&mut self.store, "conduit_on_enable")
        {
            self.refuel(DEFAULT_CALL_FUEL)?;
            func.call(&mut self.store, ()).map_err(|e| {
                ConduitError::Plugin(format!(
                    "Plugin '{}' trapped in conduit_on_enable: {}",
                    self.metadata.name, e
                ))
            })?;
        }
        Ok(())
    }

    /// Invokes the plugin's optional `conduit_on_disable` lifecycle callback prior to unload/reload.
    pub fn on_disable(&mut self) {
        if let Ok(func) = self
            .instance
            .get_typed_func::<(), ()>(&mut self.store, "conduit_on_disable")
        {
            if self.refuel(DEFAULT_CALL_FUEL).is_ok() {
                if let Err(e) = func.call(&mut self.store, ()) {
                    warn!(
                        "Plugin '{}' trapped in conduit_on_disable: {}",
                        self.metadata.name, e
                    );
                }
            }
        }
    }

    /// Dispatches a `ProxyEvent` into the Wasm plugin and decodes its `EventOutcome`.
    pub fn dispatch_event(&mut self, event: &ProxyEvent) -> Result<EventOutcome> {
        let Some(on_event) = self.on_event_fn.clone() else {
            return Ok(EventOutcome::Continue);
        };

        let payload = serde_json::to_vec(event)?;
        self.refuel(DEFAULT_CALL_FUEL)?;

        let (in_ptr, in_len) = self.write_guest_bytes(&payload)?;
        let call_result = on_event.call(&mut self.store, (in_ptr, in_len));
        self.free_guest_bytes(in_ptr, in_len);

        let packed_out = call_result.map_err(|e| {
            ConduitError::Plugin(format!(
                "Plugin '{}' trapped while handling event: {}",
                self.metadata.name, e
            ))
        })?;

        let Some((out_ptr, out_len)) = unpack_fat_ptr(packed_out) else {
            return Ok(EventOutcome::Continue);
        };

        let response_bytes = self.read_guest_bytes(out_ptr, out_len)?;
        self.free_guest_bytes(out_ptr as i32, out_len as i32);

        let outcome: EventOutcome = serde_json::from_slice(&response_bytes).map_err(|e| {
            ConduitError::Plugin(format!(
                "Plugin '{}' returned invalid EventOutcome JSON: {}",
                self.metadata.name, e
            ))
        })?;

        Ok(outcome)
    }

    fn query_metadata(&mut self) -> Result<Option<PluginMetadata>> {
        let Ok(info_fn) = self
            .instance
            .get_typed_func::<(), i64>(&mut self.store, "conduit_plugin_info")
        else {
            return Ok(None);
        };

        self.refuel(DEFAULT_CALL_FUEL)?;
        let packed = info_fn.call(&mut self.store, ()).map_err(|e| {
            ConduitError::Plugin(format!("Failed calling conduit_plugin_info: {}", e))
        })?;

        let Some((ptr, len)) = unpack_fat_ptr(packed) else {
            return Ok(None);
        };

        let bytes = self.read_guest_bytes(ptr, len)?;
        self.free_guest_bytes(ptr as i32, len as i32);

        let meta: PluginMetadata = serde_json::from_slice(&bytes).map_err(|e| {
            ConduitError::Plugin(format!("Invalid plugin metadata JSON: {}", e))
        })?;

        debug!(
            "Loaded Wasm plugin metadata: {} v{}",
            meta.name, meta.version
        );
        Ok(Some(meta))
    }

    fn refuel(&mut self, fuel: u64) -> Result<()> {
        self.store
            .set_fuel(fuel)
            .map_err(|e| ConduitError::Plugin(format!("Failed to refuel Wasm store: {}", e)))
    }

    fn write_guest_bytes(&mut self, data: &[u8]) -> Result<(i32, i32)> {
        let alloc = self.alloc_fn.clone().ok_or_else(|| {
            ConduitError::Plugin(format!(
                "Plugin '{}' exports conduit_on_event but is missing conduit_alloc",
                self.metadata.name
            ))
        })?;

        let len = i32::try_from(data.len())
            .map_err(|_| ConduitError::Plugin("Event payload exceeds i32 size".into()))?;

        let ptr = alloc.call(&mut self.store, len).map_err(|e| {
            ConduitError::Plugin(format!(
                "Plugin '{}' failed to allocate {} bytes: {}",
                self.metadata.name, len, e
            ))
        })?;

        if ptr <= 0 {
            return Err(ConduitError::Plugin(format!(
                "Plugin '{}' returned null pointer from conduit_alloc",
                self.metadata.name
            )));
        }

        self.memory
            .write(&mut self.store, ptr as usize, data)
            .map_err(|e| {
                ConduitError::Plugin(format!(
                    "Out-of-bounds write into plugin '{}' memory: {}",
                    self.metadata.name, e
                ))
            })?;

        Ok((ptr, len))
    }

    fn read_guest_bytes(&self, ptr: usize, len: usize) -> Result<Vec<u8>> {
        // Guard against unreasonably huge plugin return buffers (> 4 MiB)
        if len > 4 * 1024 * 1024 {
            return Err(ConduitError::Plugin(format!(
                "Plugin '{}' attempted to return oversized buffer ({} bytes)",
                self.metadata.name, len
            )));
        }

        let mut buf = vec![0u8; len];
        self.memory.read(&self.store, ptr, &mut buf).map_err(|e| {
            ConduitError::Plugin(format!(
                "Out-of-bounds read from plugin '{}' memory: {}",
                self.metadata.name, e
            ))
        })?;
        Ok(buf)
    }

    fn free_guest_bytes(&mut self, ptr: i32, len: i32) {
        if ptr > 0 && len > 0 {
            if let Some(dealloc) = self.dealloc_fn.clone() {
                let _ = dealloc.call(&mut self.store, (ptr, len));
            }
        }
    }
}

/// Unpacks a 64-bit `(ptr << 32) | len` return value from a Wasm guest function.
#[inline]
fn unpack_fat_ptr(packed: i64) -> Option<(usize, usize)> {
    if packed <= 0 {
        return None;
    }
    let raw = packed as u64;
    let ptr = (raw >> 32) as usize;
    let len = (raw & 0xFFFF_FFFF) as usize;
    if ptr == 0 || len == 0 {
        None
    } else {
        Some((ptr, len))
    }
}