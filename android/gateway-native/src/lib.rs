use jni::objects::{JClass, JString};
use jni::sys::{jlong, jstring};
use jni::JNIEnv;
use std::net::{IpAddr, SocketAddr};
use std::ptr::null_mut;
use tracing::{error, info};
use tracing_subscriber::prelude::__tracing_subscriber_SubscriberExt;

struct GatewayInstance {
    config: Option<GatewayConfig>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl GatewayInstance {
    fn new() -> Self {
        Self { config: None, shutdown: None }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayConfig {
    #[serde(default)]
    debug: bool,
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

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_create(
    _env: JNIEnv,
    _class: JClass,
) -> jlong {
    Box::into_raw(Box::new(GatewayInstance::new())) as usize as jlong
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_destroy(
    _env: JNIEnv,
    _class: JClass,
    handle: jlong,
) {
    if handle == 0 { return; }
    let mut instance = unsafe { Box::from_raw(handle as usize as *mut GatewayInstance) };
    if let Some(shutdown) = instance.shutdown.take() {
        let _ = shutdown.send(());
    }
    drop(instance);
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_setConfig(
    mut env: JNIEnv,
    _class: JClass,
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
        || parsed.transmit_queue_capacity == 0
    {
        return java_string(&mut env, "Gateway key or transport settings are invalid.");
    }

    let instance = unsafe { &mut *(handle as usize as *mut GatewayInstance) };
    if instance.shutdown.is_some() {
        return java_string(&mut env, "Stop the gateway before changing its configuration.");
    }
    instance.config = Some(parsed);
    null_mut()
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_run(
    mut env: JNIEnv,
    _class: JClass,
    handle: jlong,
) -> jstring {
    if handle == 0 { return java_string(&mut env, "Gateway engine handle is invalid."); }
    let instance = unsafe { &mut *(handle as usize as *mut GatewayInstance) };
    let Some(config) = instance.config.take() else {
        return java_string(&mut env, "Configure the gateway before starting it.");
    };
    if instance.shutdown.is_some() {
        return java_string(&mut env, "Gateway engine is already running.");
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    instance.shutdown = Some(shutdown_tx);

    let tracing_subscriber = tracing_subscriber::registry();
    let android_layer = match tracing_android::layer("ONEWIFI-Gateway") {
        Ok(layer) => layer,
        Err(_) => {
            instance.shutdown = None;
            return java_string(&mut env, "Could not initialize native gateway logging.");
        }
    };
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber.with(android_layer)
    );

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

    // The caller must run this blocking JNI method on a dedicated worker thread.
    // This proof of concept supports one peer per engine instance only.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            instance.shutdown = None;
            return java_string(&mut env, "Could not create the native gateway runtime.");
        }
    };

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
                    "Gateway engine failed. Check the protected diagnostic log.".to_owned()
                }
                Err(_) => "Gateway engine task failed.".to_owned(),
            },
            _ = shutdown_rx => {
                info!("Gateway engine shutdown requested.");
                String::new()
            }
        }
    });

    instance.shutdown = None;
    if result.is_empty() { null_mut() } else { java_string(&mut env, &result) }
}
