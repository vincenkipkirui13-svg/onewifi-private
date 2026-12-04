use jni::objects::{JObject, JString};
use jni::sys::{jlong, jstring};
use jni::JNIEnv;
use std::net::SocketAddr;
use std::ptr::null_mut;
use std::sync::Mutex;
use tracing::{error, info};
use tracing_subscriber::prelude::__tracing_subscriber_SubscriberExt;

pub mod multi_peer;
pub mod udp_probe;
pub mod udp_listener;

use multi_peer::MultiPeerSessionRegistry;

struct GatewayInstance {
    config: Option<GatewayConfig>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    stop_requested: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayConfig {
    private_key: String,
    bind_ip_port: SocketAddr,
    peers: Vec<PeerConfig>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerConfig {
    public_key: String,
    assigned_address: String,
}

fn java_string(env: &mut JNIEnv, message: &str) -> jstring {
    env.new_string(message).map(|s| s.into_raw()).unwrap_or(null_mut())
}

type Handle = Mutex<GatewayInstance>;

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeCreate(
    _env: JNIEnv,
    _this: JObject,
) -> jlong {
    Box::into_raw(Box::new(Mutex::new(GatewayInstance {
        config: None,
        shutdown: None,
        stop_requested: false,
    }))) as usize as jlong
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeSetConfig(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    input: JString,
) -> jstring {
    if handle == 0 { return java_string(&mut env, "Gateway engine handle is invalid."); }
    let raw: String = match env.get_string(&input) {
        Ok(value) => value.into(),
        Err(_) => return java_string(&mut env, "Could not read gateway configuration."),
    };
    let parsed = match toml::from_str::<GatewayConfig>(&raw) {
        Ok(config) => config,
        Err(_) => return java_string(&mut env, "Gateway configuration is invalid."),
    };

    if !(1024..=65535).contains(&parsed.bind_ip_port.port())
        || parsed.peers.is_empty()
        || parsed.peers.len() > multi_peer::MAX_PROTOTYPE_PEERS
    {
        return java_string(&mut env, "Gateway listener or peer settings are invalid.");
    }

    // Validate the complete peer set before storing any configuration.
    let mut validation_registry = match MultiPeerSessionRegistry::new(&parsed.private_key) {
        Ok(registry) => registry,
        Err(_) => return java_string(&mut env, "Gateway private key is invalid."),
    };
    for peer in &parsed.peers {
        if validation_registry.add_peer(&peer.public_key, &peer.assigned_address).is_err() {
            return java_string(&mut env, "One or more gateway peer assignments are invalid.");
        }
    }

    let instance = unsafe { &*(handle as usize as *mut Handle) };
    let mut state = match instance.lock() {
        Ok(state) => state,
        Err(_) => return java_string(&mut env, "Gateway engine state is unavailable."),
    };
    if state.shutdown.is_some() {
        return java_string(&mut env, "Stop the gateway before changing its configuration.");
    }
    state.config = Some(parsed);
    state.stop_requested = false;
    null_mut()
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeRun(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jstring {
    if handle == 0 { return java_string(&mut env, "Gateway engine handle is invalid."); }
    let instance = unsafe { &*(handle as usize as *mut Handle) };

    let (config, shutdown_rx) = {
        let mut state = match instance.lock() {
            Ok(state) => state,
            Err(_) => return java_string(&mut env, "Gateway engine state is unavailable."),
        };
        let Some(config) = state.config.take() else {
            return java_string(&mut env, "Configure the gateway before starting it.");
        };
        if state.shutdown.is_some() {
            return java_string(&mut env, "Gateway engine is already running.");
        }
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        state.shutdown = Some(shutdown_tx);
        if state.stop_requested {
            if let Some(sender) = state.shutdown.take() { let _ = sender.send(()); }
        }
        (config, shutdown_rx)
    };

    let mut registry = match MultiPeerSessionRegistry::new(&config.private_key) {
        Ok(registry) => registry,
        Err(_) => {
            if let Ok(mut state) = instance.lock() { state.shutdown = None; }
            return java_string(&mut env, "Gateway private key is invalid.");
        }
    };
    for peer in config.peers {
        if registry.add_peer(&peer.public_key, &peer.assigned_address).is_err() {
            if let Ok(mut state) = instance.lock() { state.shutdown = None; }
            return java_string(&mut env, "Gateway peer configuration could not be loaded.");
        }
    }

    // Blocking JNI method: called only from the dedicated foreground-service worker.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            if let Ok(mut state) = instance.lock() { state.shutdown = None; }
            return java_string(&mut env, "Could not create the native gateway runtime.");
        }
    };

    #[cfg(target_os = "android")]
    let _subscriber_guard = {
        let android_layer = match tracing_android::layer("ONEWIFI-Gateway") {
            Ok(layer) => layer,
            Err(_) => {
                if let Ok(mut state) = instance.lock() { state.shutdown = None; }
                return java_string(&mut env, "Could not initialize native gateway logging.");
            }
        };
        tracing::subscriber::set_default(tracing_subscriber::registry().with(android_layer))
    };

    #[cfg(not(target_os = "android"))]
    let _subscriber_guard = tracing::subscriber::set_default(tracing_subscriber::registry());

    let result = runtime.block_on(udp_listener::run_udp_listener(
        config.bind_ip_port,
        registry,
        shutdown_rx,
    ));

    if let Ok(mut state) = instance.lock() { state.shutdown = None; }
    match result {
        Ok(()) => {
            info!("Shared WireGuard UDP listener stopped.");
            null_mut()
        }
        Err(error_value) => {
            error!("Shared WireGuard UDP listener failed: {error_value}");
            java_string(&mut env, "Gateway UDP listener failed. Check protected diagnostics.")
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeStop(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jstring {
    if handle == 0 { return java_string(&mut env, "Gateway engine handle is invalid."); }
    let instance = unsafe { &*(handle as usize as *mut Handle) };
    let mut state = match instance.lock() {
        Ok(state) => state,
        Err(_) => return java_string(&mut env, "Gateway engine state is unavailable."),
    };
    state.stop_requested = true;
    if let Some(shutdown) = state.shutdown.take() {
        let _ = shutdown.send(());
    }
    null_mut()
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeDestroy(
    _env: JNIEnv,
    _this: JObject,
    handle: jlong,
) {
    if handle == 0 { return; }
    // Kotlin must call this only after nativeRun() has returned.
    let boxed = unsafe { Box::from_raw(handle as usize as *mut Handle) };
    {
        if let Ok(mut state) = boxed.lock() {
            state.stop_requested = true;
            if let Some(shutdown) = state.shutdown.take() {
                let _ = shutdown.send(());
            }
        }
    }
    drop(boxed);
}
