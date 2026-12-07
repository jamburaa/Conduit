use crate::abi::PluginHostCommand;
use crate::engine::{PluginMetadata, WasmPluginInstance, WasmRuntime};
use conduit_core::events::EventOutcome;
use conduit_core::{ConduitError, PluginsConfig, ProxyEvent, Result};
use notify::{Config as NotifyConfig, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::Mutex;
use tracing::{error, info, warn};

/// Manages the lifecycle, event dispatch, and filesystem hot-reloading of `.wasm` plugins.
pub struct PluginManager {
    config: PluginsConfig,
    runtime: WasmRuntime,
    plugins: Mutex<HashMap<PathBuf, WasmPluginInstance>>,
    command_tx: UnboundedSender<PluginHostCommand>,
    command_rx: Mutex<Option<UnboundedReceiver<PluginHostCommand>>>,
}

impl PluginManager {
    /// Creates the plugins directory if missing and loads all `.wasm` plugins on startup.
    pub async fn new(config: PluginsConfig) -> Result<Self> {
        let plugin_dir = Path::new(&config.directory);
        if !plugin_dir.exists() {
            fs::create_dir_all(plugin_dir)?;
            info!("Created plugins directory at '{}'", plugin_dir.display());
        }

        let runtime = WasmRuntime::new(config.max_memory_mb)?;
        let (command_tx, command_rx) = mpsc::unbounded_channel();

        let manager = Self {
            config,
            runtime,
            plugins: Mutex::new(HashMap::new()),
            command_tx,
            command_rx: Mutex::new(Some(command_rx)),
        };

        if manager.config.enabled {
            let count = manager.load_all().await?;
            info!(
                "Loaded {} WebAssembly plugin(s) from '{}'",
                count, manager.config.directory
            );
        } else {
            info!("WebAssembly plugin system is disabled in config.toml");
        }

        Ok(manager)
    }

    /// Takes ownership of the host command receiver stream for processing plugin actions.
    pub async fn take_command_receiver(&self) -> Option<UnboundedReceiver<PluginHostCommand>> {
        self.command_rx.lock().await.take()
    }

    /// Scans the configured plugins directory and loads all `.wasm` files.
    pub async fn load_all(&self) -> Result<usize> {
        if !self.config.enabled {
            return Ok(0);
        }

        let dir = Path::new(&self.config.directory);
        if !dir.exists() {
            fs::create_dir_all(dir)?;
            return Ok(0);
        }

        let mut wasm_paths = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if is_wasm_file(&path) {
                wasm_paths.push(canonical_or_owned(&path));
            }
        }

        wasm_paths.sort();

        let mut loaded = 0usize;
        for path in wasm_paths {
            match self.load_plugin_file(&path).await {
                Ok(()) => loaded += 1,
                Err(e) => error!("Failed to load plugin '{}': {}", path.display(), e),
            }
        }

        Ok(loaded)
    }

    /// Compiles and instantiates a single `.wasm` plugin file, replacing any previous instance.
    pub async fn load_plugin_file(&self, path: &Path) -> Result<()> {
        if !self.config.enabled || !is_wasm_file(path) || !path.exists() {
            return Ok(());
        }

        let key = canonical_or_owned(path);
        let fallback_name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown-plugin")
            .to_string();

        let wasm_bytes = tokio::fs::read(&key).await?;
        if wasm_bytes.is_empty() {
            return Ok(());
        }

        let module = self.runtime.compile_module(&wasm_bytes)?;
        let instance =
            self.runtime
                .instantiate(&fallback_name, &module, self.command_tx.clone())?;

        let meta = instance.metadata().clone();

        let mut guard = self.plugins.lock().await;
        if let Some(mut previous) = guard.insert(key, instance) {
            previous.on_disable();
            info!(
                "Hot-reloaded plugin '{}' v{}",
                meta.name, meta.version
            );
        } else {
            info!(
                "Enabled plugin '{}' v{}",
                meta.name, meta.version
            );
        }

        Ok(())
    }

    /// Unloads and disables a plugin when its `.wasm` file is removed from disk.
    pub async fn unload_plugin_file(&self, path: &Path) -> bool {
        let key = canonical_or_owned(path);
        let mut guard = self.plugins.lock().await;

        // Match either by canonical path or matching file name if the file no longer exists on disk
        let removed = guard.remove(&key).or_else(|| {
            let file_name = path.file_name()?;
            let matched_key = guard
                .keys()
                .find(|k| k.file_name() == Some(file_name))
                .cloned()?;
            guard.remove(&matched_key)
        });

        if let Some(mut instance) = removed {
            let name = instance.metadata().name.clone();
            instance.on_disable();
            info!("Unloaded plugin '{}'", name);
            true
        } else {
            false
        }
    }

    /// Cleanly disables all active plugins and reloads everything from the plugins directory.
    pub async fn reload_all(&self) -> Result<usize> {
        {
            let mut guard = self.plugins.lock().await;
            for (_, mut instance) in guard.drain() {
                instance.on_disable();
            }
        }
        self.load_all().await
    }

    /// Returns metadata for all currently active plugins.
    pub async fn list_plugins(&self) -> Vec<PluginMetadata> {
        let guard = self.plugins.lock().await;
        let mut list: Vec<PluginMetadata> = guard
            .values()
            .map(|inst| inst.metadata().clone())
            .collect();
        list.sort_by(|a, b| a.name.cmp(&b.name));
        list
    }

    /// Dispatches a `ProxyEvent` sequentially across all loaded plugins.
    ///
    /// Stops early if a plugin returns `EventOutcome::Cancel` or `EventOutcome::Redirect`.
    pub async fn dispatch_event(&self, event: &ProxyEvent) -> EventOutcome {
        if !self.config.enabled {
            return EventOutcome::Continue;
        }

        let mut guard = self.plugins.lock().await;
        if guard.is_empty() {
            return EventOutcome::Continue;
        }

        for instance in guard.values_mut() {
            match instance.dispatch_event(event) {
                Ok(EventOutcome::Continue) => {}
                Ok(outcome) => return outcome,
                Err(e) => {
                    warn!(
                        "Plugin '{}' encountered an error handling event: {}",
                        instance.metadata().name, e
                    );
                }
            }
        }

        EventOutcome::Continue
    }

    /// Spawns a background filesystem watcher that hot-reloads `.wasm` files on create/modify/remove.
    pub fn start_hot_reload_watcher(self: &Arc<Self>) -> Result<()> {
        if !self.config.enabled || !self.config.hot_reload {
            return Ok(());
        }

        let watch_dir = PathBuf::from(&self.config.directory);
        if !watch_dir.exists() {
            fs::create_dir_all(&watch_dir)?;
        }

        let (fs_tx, mut fs_rx) = mpsc::unbounded_channel::<Event>();

        let mut watcher = RecommendedWatcher::new(
            move |res: notify::Result<Event>| {
                if let Ok(event) = res {
                    let _ = fs_tx.send(event);
                }
            },
            NotifyConfig::default(),
        )
        .map_err(|e| ConduitError::Plugin(format!("Failed to start plugin file watcher: {}", e)))?;

        watcher
            .watch(&watch_dir, RecursiveMode::NonRecursive)
            .map_err(|e| {
                ConduitError::Plugin(format!(
                    "Failed to watch plugins directory '{}': {}",
                    watch_dir.display(),
                    e
                ))
            })?;

        let manager = Arc::clone(self);
        tokio::spawn(async move {
            // Keep the watcher handle alive for the lifetime of the proxy
            let _watcher_guard = watcher;

            while let Some(event) = fs_rx.recv().await {
                let wasm_targets: Vec<PathBuf> = event
                    .paths
                    .into_iter()
                    .filter(|p| is_wasm_file(p))
                    .collect();

                if wasm_targets.is_empty() {
                    continue;
                }

                // Short debounce so files still being copied/compiled are completely written
                tokio::time::sleep(Duration::from_millis(150)).await;

                match event.kind {
                    EventKind::Remove(_) => {
                        for path in wasm_targets {
                            manager.unload_plugin_file(&path).await;
                        }
                    }
                    EventKind::Create(_) | EventKind::Modify(_) => {
                        for path in wasm_targets {
                            if path.exists() {
                                if let Err(e) = manager.load_plugin_file(&path).await {
                                    error!(
                                        "Hot-reload failed for '{}': {}",
                                        path.display(),
                                        e
                                    );
                                }
                            } else {
                                manager.unload_plugin_file(&path).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
        });

        info!(
            "Plugin hot-reload watcher active on '{}'",
            watch_dir.display()
        );
        Ok(())
    }
}

#[inline]
fn is_wasm_file(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.eq_ignore_ascii_case("wasm"))
        .unwrap_or(false)
}

fn canonical_or_owned(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}