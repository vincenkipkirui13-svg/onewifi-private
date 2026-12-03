use jni::objects::{JObject, JString};
use jni::sys::{jlong, jstring};
use jni::JNIEnv;
use std::net::{IpAddr, SocketAddr};
use std::ptr::null_mut;
use std::sync::Mutex;
use tracing::{error, info};
use tracing_subscriber::prelude::__tracing_subscriber_SubscriberExt;

pub mod multi_peer;

struct GatewayInstance {
    config: Option<GatewayConfig>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    stop_requested: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayConfig {
    private_key: String,
    peer_key: String,
    peer_endpoint: Option<SocketAddr>,
    keepalive_interval: Option<u16>,
    bind_ip_port: SocketAddr,
    dns_addr: Option<SocketAddr>,
    pingable: Option<IpAddr>,
    mtu: usize,
    tcp_buffer_size: usize,
    #[serde(default)]
    incoming_udp: Vec<PortForward>,
    #[serde(default)]
    incoming_tcp: Vec<PortForward>,
    transmit_queue_capacity: usize,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PortForward {
    host: SocketAddr,
    src: Option<SocketAddr>,
    dst: SocketAddr,
}

impl From<PortForward> for libwgslirpy::router::PortForward {
    fn from(value: PortForward) -> Self {
        Self { host: value.host, src: value.src, dst: value.dst }
    }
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

    if libwgslirpy::parsebase64_32(&parsed.peer_key).is_err()
        || libwgslirpy::parsebase64_32(&parsed.private_key).is_err()
        || parsed.mtu < 576
        || parsed.mtu > 1420
        || parsed.tcp_buffer_size == 0
        || parsed.transmit_queue_capacity == 0
    {
        return java_string(&mut env, "Gateway key or transport settings are invalid.");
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

    let router_options = libwgslirpy::router::Opts {
        dns_addr: config.dns_addr,
        pingable: config.pingable,
        mtu: config.mtu,
        tcp_buffer_size: config.tcp_buffer_size,
        incoming_udp: config.incoming_udp.into_iter().map(Into::into).collect(),
        incoming_tcp: config.incoming_tcp.into_iter().map(Into::into).collect(),
    };
    let wireguard_options = libwgslirpy::wg::Opts {
        private_key: libwgslirpy::parsebase64_32(&config.private_key).unwrap().into(),
        peer_key: libwgslirpy::parsebase64_32(&config.peer_key).unwrap().into(),
        peer_endpoint: config.peer_endpoint,
        keepalive_interval: config.keepalive_interval,
        bind_ip_port: config.bind_ip_port,
    };

    // Blocking JNI method: call from a dedicated worker thread, never the UI.
    // wgslirpy currently supports exactly one peer per engine instance.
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

    // Host-side unit tests do not link Android's liblog. Android builds use
    // the platform logger above; non-Android targets use a plain registry.
    #[cfg(not(target_os = "android"))]
    let _subscriber_guard = tracing::subscriber::set_default(tracing_subscriber::registry());

    let result = runtime.block_on(async move {
        let task = tokio::spawn(libwgslirpy::run(
            wireguard_options,
            router_options,
            config.transmit_queue_capacity,
        ));
        tokio::select! {
            joined = task => match joined {
                Ok(Ok(())) => "Gateway engine stopped unexpectedly.".to_owned(),
                Ok(Err(error)) => {
                    error!("Gateway engine failed: {error}");
                    "Gateway engine failed. Check protected diagnostics.".to_owned()
                }
                Err(_) => "Gateway engine task failed.".to_owned(),
            },
            _ = shutdown_rx => {
                info!("Gateway engine shutdown requested.");
                String::new()
            }
        }
    });

    if let Ok(mut state) = instance.lock() { state.shutdown = None; }
    if result.is_empty() { null_mut() } else { java_string(&mut env, &result) }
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
