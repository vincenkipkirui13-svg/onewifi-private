use jni::objects::{JObject, JString};
use jni::sys::{jint, jlong, jstring};
use jni::JNIEnv;
use std::net::SocketAddr;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use zeroize::Zeroize;
use std::ptr::null_mut;
use std::os::fd::FromRawFd;
use std::sync::{atomic::{AtomicU8, Ordering}, Arc, Mutex};
use std::os::fd::RawFd;
use crate::udp_egress_broker::UdpEgressBroker;
use tracing::{error, info};
use tracing_subscriber::prelude::__tracing_subscriber_SubscriberExt;

pub mod flow_policy;
pub mod multi_peer;
pub mod udp_probe;
pub mod udp_listener;
pub mod udp_egress_broker;
pub mod tcp_egress;
pub mod peer_task_handles;

#[cfg(test)]
mod isolation_tests;

use multi_peer::MultiPeerSessionRegistry;

struct GatewayInstance {
    config: Option<GatewayConfig>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    stop_requested: bool,
    status: Arc<AtomicU8>,
    egress_broker: Arc<UdpEgressBroker>,
    peer_revoke_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    peer_add_tx: Option<tokio::sync::mpsc::Sender<udp_listener::PeerAddCommand>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GatewayConfig {
    private_key: String,
    bind_ip_port: SocketAddr,
    peers: Vec<PeerConfig>,
    #[serde(default)]
    udp_probe: Option<UdpProbeConfig>,
}

impl Drop for GatewayConfig {
    fn drop(&mut self) {
        self.private_key.zeroize();
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct UdpProbeConfig {
    challenge_id: String,
    secret: String,
    verifier_address: SocketAddr,
}

impl Drop for UdpProbeConfig {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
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

fn parse_uuid_bytes(value: &str) -> Option<[u8; 16]> {
    let compact: String = value.chars().filter(|c| *c != '-').collect();
    if compact.len() != 32 || !compact.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut output = [0u8; 16];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&compact[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(output)
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeCreate(
    _env: JNIEnv,
    _this: JObject,
) -> jlong {
    Box::into_raw(Box::new(Mutex::new(GatewayInstance {
        config: None,
        shutdown: None,
        stop_requested: false,
        status: Arc::new(AtomicU8::new(0)),
        egress_broker: Arc::new(UdpEgressBroker::new(1)),
        peer_revoke_tx: None,
        peer_add_tx: None,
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
    let mut raw: String = match env.get_string(&input) {
        Ok(value) => value.into(),
        Err(_) => return java_string(&mut env, "Could not read gateway configuration."),
    };
    let parse_result = toml::from_str::<GatewayConfig>(&raw);
    raw.zeroize();
    let parsed = match parse_result {
        Ok(config) => config,
        Err(_) => return java_string(&mut env, "Gateway configuration is invalid."),
    };

    if !(1024..=65535).contains(&parsed.bind_ip_port.port())
        || parsed.peers.is_empty()
        || parsed.peers.len() > multi_peer::MAX_PROTOTYPE_PEERS
    {
        return java_string(&mut env, "Gateway listener or peer settings are invalid.");
    }

    if let Some(probe) = &parsed.udp_probe {
        if parse_uuid_bytes(&probe.challenge_id).is_none()
            || URL_SAFE_NO_PAD.decode(&probe.secret).map(|v| v.len() != 32).unwrap_or(true)
            || probe.verifier_address.port() == 0
        {
            return java_string(&mut env, "UDP verifier challenge configuration is invalid.");
        }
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
    socket_fd: jint,
) -> jstring {
    if socket_fd < 0 {
        return java_string(&mut env, "Gateway UDP socket descriptor is invalid.");
    }
    // Adopt the descriptor immediately. This owner closes it on every early return
    // until it is moved into Tokio's UdpSocket below.
    let std_socket = unsafe { std::net::UdpSocket::from_raw_fd(socket_fd) };
    if handle == 0 { return java_string(&mut env, "Gateway engine handle is invalid."); }
    let instance = unsafe { &*(handle as usize as *mut Handle) };

    let (mut config, shutdown_rx, status, egress_broker, peer_revoke_rx, peer_add_rx) = {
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
        let (peer_revoke_tx, peer_revoke_rx) = tokio::sync::mpsc::unbounded_channel();
        let (peer_add_tx, peer_add_rx) = tokio::sync::mpsc::channel(16);
        state.peer_revoke_tx = Some(peer_revoke_tx);
        state.peer_add_tx = Some(peer_add_tx);
        let status = Arc::clone(&state.status);
        status.store(1, Ordering::Release);
        state.shutdown = Some(shutdown_tx);
        if state.stop_requested {
            if let Some(sender) = state.shutdown.take() { let _ = sender.send(()); }
        }
        (config, shutdown_rx, status, Arc::clone(&state.egress_broker), peer_revoke_rx, peer_add_rx)
    };

    let mut registry = match MultiPeerSessionRegistry::new(&config.private_key) {
        Ok(registry) => {
            config.private_key.zeroize();
            registry
        },
        Err(_) => {
            if let Ok(mut state) = instance.lock() { state.shutdown = None; state.peer_revoke_tx = None; state.peer_add_tx = None; }
            status.store(4, Ordering::Release);
            return java_string(&mut env, "Gateway private key is invalid.");
        }
    };
    for peer in config.peers.drain(..) {
        if registry.add_peer(&peer.public_key, &peer.assigned_address).is_err() {
            if let Ok(mut state) = instance.lock() { state.shutdown = None; state.peer_revoke_tx = None; state.peer_add_tx = None; }
            status.store(4, Ordering::Release);
            return java_string(&mut env, "Gateway peer configuration could not be loaded.");
        }
    }

    if std_socket.set_nonblocking(true).is_err() {
        if let Ok(mut state) = instance.lock() { state.shutdown = None; state.peer_revoke_tx = None; state.peer_add_tx = None; }
        status.store(4, Ordering::Release);
        return java_string(&mut env, "Could not prepare the home UDP socket.");
    }

    // Blocking JNI method: called only from the dedicated foreground-service worker.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            if let Ok(mut state) = instance.lock() { state.shutdown = None; state.peer_revoke_tx = None; state.peer_add_tx = None; }
            status.store(4, Ordering::Release);
            return java_string(&mut env, "Could not create the native gateway runtime.");
        }
    };

    #[cfg(target_os = "android")]
    let _subscriber_guard = {
        let android_layer = match tracing_android::layer("ONEWIFI-Gateway") {
            Ok(layer) => layer,
            Err(_) => {
                if let Ok(mut state) = instance.lock() { state.shutdown = None; state.peer_revoke_tx = None; state.peer_add_tx = None; }
                status.store(4, Ordering::Release);
                return java_string(&mut env, "Could not initialize native gateway logging.");
            }
        };
        tracing::subscriber::set_default(tracing_subscriber::registry().with(android_layer))
    };

    #[cfg(not(target_os = "android"))]
    let _subscriber_guard = tracing::subscriber::set_default(tracing_subscriber::registry());

    let probe = config.udp_probe.take().and_then(|mut value| {
        let challenge_id = parse_uuid_bytes(&value.challenge_id)?;
        let mut secret_text = std::mem::take(&mut value.secret);
        let mut secret_vec = URL_SAFE_NO_PAD.decode(&secret_text).ok()?;
        secret_text.zeroize();
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&secret_vec);
        secret_vec.zeroize();
        Some(udp_listener::UdpProbeConfig {
            challenge_id,
            secret,
            verifier_endpoint: value.verifier_address,
        })
    });
    let expected_port = config.bind_ip_port.port();
    // Keep an independent status handle outside the async task: the task owns
    // its clone, while this handle records the final result after block_on.
    let status_after_run = Arc::clone(&status);
    let result = runtime.block_on(async move {
        let socket = match tokio::net::UdpSocket::from_std(std_socket) {
            Ok(socket) => socket,
            Err(error) => return Err(error),
        };
        let local_address = socket.local_addr()?;
        if local_address.port() != expected_port {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Android UDP socket port does not match gateway configuration.",
            ));
        }
        udp_listener::run_udp_listener_on_socket_with_egress(
            socket,
            registry,
            shutdown_rx,
            probe,
            Arc::clone(&status),
            egress_broker,
            peer_revoke_rx,
            peer_add_rx,
        ).await
    });

    if let Ok(mut state) = instance.lock() { state.shutdown = None; state.peer_revoke_tx = None; state.peer_add_tx = None; }
    match result {
        Ok(()) => {
            status_after_run.store(3, Ordering::Release);
            info!("Shared WireGuard UDP listener stopped.");
            null_mut()
        }
        Err(error_value) => {
            status_after_run.store(4, Ordering::Release);
            error!("Shared WireGuard UDP listener failed: {error_value}");
            java_string(&mut env, "Gateway UDP listener failed. Check protected diagnostics.")
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeNextEgressRequest(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jstring {
    if handle == 0 { return null_mut(); }
    let instance = unsafe { &*(handle as usize as *mut Handle) };
    let request = match instance.lock() {
        Ok(state) => state.egress_broker.poll_request(),
        Err(_) => return null_mut(),
    };
    let Some(request) = request else { return null_mut(); };
    let destination_ip = request.destination.ip().to_string();
    let protocol = match request.protocol {
        crate::udp_egress_broker::EgressProtocol::Udp => "udp",
        crate::udp_egress_broker::EgressProtocol::Tcp => "tcp",
    };
    let json = format!(
        "{{\"protocol\":\"{}\",\"requestId\":{},\"peerPublicKey\":\"{}\",\"flowId\":{},\"destinationIp\":\"{}\",\"destinationPort\":{},\"networkGeneration\":{},\"deadlineUnixMs\":{}}}",
        protocol,
        request.request_id,
        request.peer_public_key,
        request.flow_id,
        destination_ip,
        request.destination.port(),
        request.network_generation,
        request.deadline_unix_ms
    );
    java_string(&mut env, &json)
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeSubmitEgressSocket(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    request_id: jlong,
    network_generation: jlong,
    socket_fd: jint,
) -> jstring {
    if handle == 0 { return java_string(&mut env, "Gateway engine handle is invalid."); }
    if request_id <= 0 || network_generation < 0 || socket_fd < 0 {
        return java_string(&mut env, "UDP egress socket hand-off parameters are invalid.");
    }
    let instance = unsafe { &*(handle as usize as *mut Handle) };
    let result = match instance.lock() {
        Ok(state) => state.egress_broker.submit_socket_fd(
            request_id as u64,
            network_generation as u64,
            socket_fd as RawFd,
        ),
        Err(_) => return java_string(&mut env, "Gateway engine state is unavailable."),
    };
    match result {
        Ok(()) => null_mut(),
        Err(_) => java_string(&mut env, "Native gateway rejected the UDP socket hand-off."),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeRevokePeer(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    peer_public_key: JString,
) -> jstring {
    if handle == 0 { return java_string(&mut env, "Gateway engine handle is invalid."); }
    let peer: String = match env.get_string(&peer_public_key) {
        Ok(value) => value.into(),
        Err(_) => return java_string(&mut env, "Peer public key is invalid."),
    };
    if peer.is_empty() || peer.len() > 128 {
        return java_string(&mut env, "Peer public key is invalid.");
    }
    let instance = unsafe { &*(handle as usize as *mut Handle) };
    let state = match instance.lock() {
        Ok(state) => state,
        Err(_) => return java_string(&mut env, "Gateway engine state is unavailable."),
    };
    state.egress_broker.revoke_peer(&peer);
    if let Some(sender) = state.peer_revoke_tx.as_ref() {
        if sender.send(peer).is_err() {
            return java_string(&mut env, "Gateway listener is not accepting peer revocations.");
        }
    } else {
        return java_string(&mut env, "Gateway listener is not running.");
    }
    null_mut()
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeAddPeer(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    peer_public_key: JString,
    assigned_address: JString,
) -> jstring {
    if handle == 0 { return java_string(&mut env, "Gateway engine handle is invalid."); }
    let peer: String = match env.get_string(&peer_public_key) {
        Ok(value) => value.into(),
        Err(_) => return java_string(&mut env, "Peer public key is invalid."),
    };
    let address: String = match env.get_string(&assigned_address) {
        Ok(value) => value.into(),
        Err(_) => return java_string(&mut env, "Assigned peer address is invalid."),
    };
    if peer.len() != 44 || address.len() > 15 || address.is_empty() {
        return java_string(&mut env, "Peer installation parameters are invalid.");
    }
    let instance = unsafe { &*(handle as usize as *mut Handle) };
    let sender = match instance.lock() {
        Ok(state) => match state.peer_add_tx.as_ref() {
            Some(sender) => sender.clone(),
            None => return java_string(&mut env, "Gateway listener is not running."),
        },
        Err(_) => return java_string(&mut env, "Gateway engine state is unavailable."),
    };
    let (reply_tx, reply_rx) = std::sync::mpsc::channel();
    if sender.try_send(udp_listener::PeerAddCommand {
        public_key: peer,
        assigned_address: address,
        reply: reply_tx,
    }).is_err() {
        return java_string(&mut env, "Gateway peer command queue is full or the listener is stopped.");
    }
    match reply_rx.recv_timeout(std::time::Duration::from_secs(5)) {
        Ok(Ok(())) => null_mut(),
        Ok(Err(_)) => java_string(&mut env, "Native gateway rejected the peer assignment."),
        Err(_) => java_string(&mut env, "Peer installation confirmation timed out; outcome is unknown."),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeUpdateNetworkGeneration(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
    network_generation: jlong,
) -> jstring {
    if handle == 0 || network_generation <= 0 {
        return java_string(&mut env, "Home Wi-Fi generation is invalid.");
    }
    let instance = unsafe { &*(handle as usize as *mut Handle) };
    let state = match instance.lock() {
        Ok(state) => state,
        Err(_) => return java_string(&mut env, "Gateway engine state is unavailable."),
    };
    state.egress_broker.set_network_generation(network_generation as u64);
    null_mut()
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
pub extern "system" fn Java_com_onewifi_privateapp_NativeGatewayBridge_nativeStatus(
    mut env: JNIEnv,
    _this: JObject,
    handle: jlong,
) -> jstring {
    if handle == 0 { return java_string(&mut env, "Stopped"); }
    let instance = unsafe { &*(handle as usize as *mut Handle) };
    let state = match instance.lock() {
        Ok(state) => state,
        Err(_) => return java_string(&mut env, "Status unavailable"),
    };
    let message = match state.status.load(Ordering::Acquire) {
        1 => "Starting",
        2 => "Listening — UDP socket bound; public endpoint not yet verified",
        3 => "Stopped",
        4 => "Failed — check protected diagnostics",
        _ => "Idle",
    };
    java_string(&mut env, message)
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
