package com.onewifi.privateapp

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.net.InetAddress
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

/**
 * Explicitly started, process-local owner gateway runner.
 *
 * The foreground service verifies and renews its own short Home Gateway lease.
 * It fails closed: a role loss stops the native listener immediately, and a
 * prolonged coordination-service outage stops it before the server lease expires.
 * No inner traffic is forwarded yet.
 */
internal class GatewayForegroundService : Service() {
    private val worker = Executors.newSingleThreadExecutor()
    private val stopping = AtomicBoolean(false)
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile private var leaseJob: Job? = null

    @Volatile
    private var nativeHandle: Long = 0L

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                requestStop()
                stopSelf(startId)
            }
            ACTION_START -> {
                val config = takePendingConfig()
                if (config == null) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                if (!serviceActive.compareAndSet(false, true)) {
                    return START_NOT_STICKY
                }
                stopping.set(false)
                try {
                    startAsForeground()
                    worker.execute { runGateway(config, startId) }
                } catch (error: Exception) {
                    serviceActive.set(false)
                    lastStatusMessage = "Failed — Android could not start the gateway foreground service."
                    android.util.Log.e(TAG, "Could not promote gateway service to foreground.", error)
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
            }
            else -> stopSelf(startId)
        }
        return START_NOT_STICKY
    }

    private fun startAsForeground() {
        val notification = buildNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun runGateway(config: String, startId: Int) {
        var handle = 0L
        var pendingSocketFd = -1
        var networkMonitor: HomeGatewayNetworkMonitor? = null
        var egressSocketJob: Job? = null
        var peerRevocationJob: Job? = null
        val networkGeneration = AtomicLong(1L)
        try {
            check(!stopping.get()) { "Gateway start was cancelled." }

            // Do not monitor or open a listener unless this phone currently owns
            // an approved, unexpired server-side gateway lease.
            val credential = DeviceKeyStore(this).getDeviceCredential()
                ?: throw IllegalStateException("This phone has no enrolled device credential.")
            val initialHeartbeat = runBlocking {
                DeviceHeartbeatApi().sendHeartbeat(ONEWIFI_SERVICE_URL, credential)
            }
            check(initialHeartbeat.approved && initialHeartbeat.isHomeGateway) {
                "This phone no longer holds the active Home Gateway role."
            }

            if (config.isBlank()) {
                val selectedNetwork = HomeWifiNetworkSelector(this).requireValidatedHomeWifi()
                networkMonitor = HomeGatewayNetworkMonitor(this, selectedNetwork) { reason ->
                    lastStatusMessage = reason
                    android.util.Log.w(TAG, reason)
                    requestStop()
                }
                networkMonitor.start()
                startLeaseMonitor(credential)
                lastStatusMessage = "Home Gateway role monitored on validated Wi-Fi. No peer listener is running."
                while (!stopping.get()) {
                    Thread.sleep(1_000)
                }
                return
            }

            handle = NativeGatewayBridge.create()
            nativeHandle = handle
            activeNativeHandle = handle
            lastStatusMessage = "Starting experimental UDP listener…"
            NativeGatewayBridge.configure(handle, config)
            val listenPort = Regex("""(?m)^\s*bind_ip_port\s*=\s*"0\.0\.0\.0:(\d+)"\s*$""")
                .find(config)?.groupValues?.get(1)?.toIntOrNull()
                ?: throw IllegalArgumentException("Gateway listener address is invalid.")

            val boundSocket = HomeGatewayUdpSocketFactory(this).createBoundSocket(listenPort)
            pendingSocketFd = boundSocket.fileDescriptor
            networkMonitor = HomeGatewayNetworkMonitor(this, boundSocket.network) { reason ->
                lastStatusMessage = reason
                android.util.Log.w(TAG, reason)
                // Invalidate every outstanding hand-off before stopping the listener.
                val nextGeneration = networkGeneration.incrementAndGet()
                try {
                    NativeGatewayBridge.updateNetworkGeneration(handle, nextGeneration)
                } catch (error: Exception) {
                    android.util.Log.e(TAG, "Could not invalidate stale egress requests after home-network loss.", error)
                }
                try {
                    NativeGatewayBridge.stop(handle)
                } catch (error: Exception) {
                    android.util.Log.e(TAG, "Could not stop gateway after home-network loss.", error)
                }
            }
            networkMonitor.start()
            startLeaseMonitor(credential)

            // Polling is deliberately bounded and idle until native authenticated
            // UDP flows begin requesting sockets. Each returned descriptor is
            // transferred once; rejected descriptors are closed here.
            egressSocketJob = startEgressSocketWorker(handle, networkGeneration)
            peerRevocationJob = startPeerSyncWorker(handle, credential)

            // Ownership transfers to Rust at JNI entry; Rust closes the descriptor on exit.
            val socketFd = pendingSocketFd
            pendingSocketFd = -1
            val failure = NativeGatewayBridge.run(handle, socketFd)
            runBlocking {
                egressSocketJob?.cancelAndJoin()
                peerRevocationJob?.cancelAndJoin()
            }
            egressSocketJob = null
            peerRevocationJob = null
            lastStatusMessage = if (failure.isNullOrBlank()) "Stopped" else "Failed — $failure"
            if (!failure.isNullOrBlank()) {
                android.util.Log.e(TAG, "Native gateway stopped with an error: $failure")
            }
        } catch (error: Exception) {
            lastStatusMessage = "Failed — gateway engine could not start; check protected diagnostics."
            android.util.Log.e(TAG, "Gateway engine could not start or continue.", error)
        } finally {
            runBlocking {
                egressSocketJob?.cancelAndJoin()
                peerRevocationJob?.cancelAndJoin()
            }
            egressSocketJob = null
            peerRevocationJob = null
            leaseJob?.cancel()
            leaseJob = null
            networkMonitor?.close()
            if (pendingSocketFd >= 0) {
                try {
                    ParcelFileDescriptor.adoptFd(pendingSocketFd).close()
                } catch (error: Exception) {
                    android.util.Log.e(TAG, "Could not close an untransferred home UDP descriptor.", error)
                }
            }
            nativeHandle = 0L
            activeNativeHandle = 0L
            if (handle != 0L) {
                try {
                    NativeGatewayBridge.destroy(handle)
                } catch (error: Exception) {
                    android.util.Log.e(TAG, "Could not release native gateway resources.", error)
                }
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            serviceActive.set(false)
            stopSelf(startId)
        }
    }

    private fun startEgressSocketWorker(handle: Long, networkGeneration: AtomicLong): Job =
        serviceScope.launch(Dispatchers.IO) {
            val factory = HomeGatewayEgressSocketFactory(this@GatewayForegroundService)
            val socketJobs = mutableSetOf<Job>()
            while (isActive && !stopping.get()) {
                socketJobs.removeAll { it.isCompleted }
                if (socketJobs.size >= MAX_CONCURRENT_EGRESS_SOCKET_CREATIONS) {
                    delay(EGRESS_POLL_INTERVAL_MS)
                    continue
                }

                val encoded = try {
                    NativeGatewayBridge.nextEgressRequest(handle)
                } catch (error: Exception) {
                    android.util.Log.w(TAG, "Native egress request polling stopped.", error)
                    break
                }
                if (encoded.isNullOrBlank()) {
                    delay(EGRESS_POLL_INTERVAL_MS)
                    continue
                }

                // Socket creation runs independently: one slow TCP connect must
                // not block other family peers' already-queued UDP/TCP requests.
                // The native broker caps total pending requests at the same 16.
                socketJobs += launch(Dispatchers.IO) {
                    var detachedFd = -1
                    var transferred = false
                    var protocol = "unknown"
                    try {
                        val request = JSONObject(encoded)
                        val validated = GatewayEgressRequest(
                            protocol = request.getString("protocol"),
                            requestId = request.getLong("requestId"),
                            networkGeneration = request.getLong("networkGeneration"),
                            destinationIp = request.getString("destinationIp"),
                            destinationPort = request.getInt("destinationPort"),
                            deadlineUnixMs = request.getLong("deadlineUnixMs")
                        )
                        protocol = validated.protocol
                        val destination = validated.validate(
                            expectedNetworkGeneration = networkGeneration.get(),
                            nowUnixMs = System.currentTimeMillis()
                        )
                        val bound = if (protocol == "tcp") {
                            factory.createTcpSocket(destination, validated.destinationPort)
                        } else {
                            factory.createUdpSocket(destination, validated.destinationPort)
                        }
                        detachedFd = bound.fileDescriptor
                        check(validated.networkGeneration == networkGeneration.get()) {
                            "Home Wi-Fi changed while the egress socket was being created."
                        }
                        NativeGatewayBridge.submitEgressSocket(
                            handle, validated.requestId, validated.networkGeneration, detachedFd
                        )
                        transferred = true
                    } catch (error: Exception) {
                        android.util.Log.w(TAG, "A bounded $protocol egress socket request was rejected.", error)
                    } finally {
                        if (detachedFd >= 0 && !transferred) {
                            try {
                                ParcelFileDescriptor.adoptFd(detachedFd).close()
                            } catch (closeError: Exception) {
                                android.util.Log.w(TAG, "Could not close rejected egress descriptor.", closeError)
                            }
                        }
                    }
                }
            }
        }

    /**
     * Installs pending peers only after the native listener reports that its
     * UDP socket is bound. A peer is acknowledged server-side only after the
     * native registry confirms the exact key/address pair and the gateway
     * signs a fresh, assignment-bound challenge with its Android Keystore key.
     * Exact native retries are idempotent. Revocations are applied after the
     * queue additions, and vpnReady remains false until end-to-end forwarding
     * is independently verified.
     */
    private fun startPeerSyncWorker(handle: Long, credential: String): Job =
        serviceScope.launch(Dispatchers.IO) {
            val processedRevocations = mutableSetOf<String>()
            val queueApi = GatewayPeerSyncApi()
            val receiptApi = InstallationReceiptApi()
            val signingKeys = InstallationSigningKeyStore()
            var signingPublicKey: String? = null
            var listenerReady = false
            while (isActive && !stopping.get()) {
                try {
                    if (!listenerReady) {
                        val status = NativeGatewayBridge.status(handle)
                        if (status.startsWith("Failed") || status == "Stopped") {
                            throw IllegalStateException("Native listener stopped before peer synchronization.")
                        }
                        listenerReady = status.startsWith("Listening")
                        if (!listenerReady) {
                            delay(PEER_REVOCATION_POLL_INTERVAL_MS)
                            continue
                        }
                    }

                    if (signingPublicKey == null) {
                        val newPublicKey = signingKeys.publicKeyBase64Url()
                        receiptApi.registerSigningKey(ONEWIFI_SERVICE_URL, credential, newPublicKey)
                        signingPublicKey = newPublicKey
                    }
                    val queue = queueApi.fetchPendingPeers(ONEWIFI_SERVICE_URL, credential)
                    for (peer in queue.peers) {
                        if (!isActive || stopping.get()) break
                        try {
                            // Reinstall active assignments into a fresh native registry after
                            // service/process restarts. Only new pending assignments need a
                            // signed receipt to transition the backend state to active.
                            NativeGatewayBridge.addPeer(handle, peer.publicKey, peer.assignedAddress)
                            if (peer.assignmentStatus == "active") {
                                android.util.Log.i(TAG, "An active family peer was restored to the native gateway after reconciliation.")
                                continue
                            }
                            val challenge = receiptApi.requestChallenge(
                                ONEWIFI_SERVICE_URL,
                                credential,
                                peer.assignmentId
                            )
                            check(
                                challenge.assignmentId == peer.assignmentId &&
                                challenge.remoteDeviceId == peer.deviceId &&
                                challenge.peerPublicKey == peer.publicKey &&
                                challenge.assignedAddress == peer.assignedAddress
                            ) { "Server installation challenge does not match the pending peer." }
                            val payload = InstallationReceiptPayload.canonical(
                                challenge,
                                challenge.gatewayDeviceId
                            )
                            val signature = signingKeys.signReceipt(payload)
                            receiptApi.submitReceipt(
                                ONEWIFI_SERVICE_URL,
                                credential,
                                challenge,
                                signature
                            )
                            android.util.Log.i(TAG, "The signed installation receipt was accepted for a pending family peer.")
                        } catch (error: Exception) {
                            android.util.Log.w(TAG, "Could not complete secure peer installation acknowledgement yet; it will be retried.", error)
                        }
                    }

                    // Apply revocations after active-peer restoration and pending additions.
                    for (revokedPeer in queue.revokedPeers) {
                        if (!isActive || stopping.get()) break
                        if (!processedRevocations.add(revokedPeer.assignmentId)) continue
                        try {
                            NativeGatewayBridge.revokePeer(handle, revokedPeer.publicKey)
                            android.util.Log.i(TAG, "A revoked family peer was removed from the active gateway.")
                        } catch (error: Exception) {
                            processedRevocations.remove(revokedPeer.assignmentId)
                            android.util.Log.w(TAG, "Could not apply a peer revocation yet; it will be retried.", error)
                        }
                    }
                } catch (error: Exception) {
                    android.util.Log.w(TAG, "Peer installation/revocation reconciliation is temporarily unavailable.", error)
                }
                delay(PEER_REVOCATION_POLL_INTERVAL_MS)
            }
        }

    private fun startLeaseMonitor(credential: String) {
        leaseJob?.cancel()
        leaseJob = serviceScope.launch {
            var lastSuccessfulHeartbeat = SystemClock.elapsedRealtime()
            while (isActive && !stopping.get()) {
                delay(HEARTBEAT_INTERVAL_MS)
                try {
                    val heartbeat = DeviceHeartbeatApi().sendHeartbeat(ONEWIFI_SERVICE_URL, credential)
                    if (!heartbeat.approved || !heartbeat.isHomeGateway) {
                        lastStatusMessage = "Home Gateway role was replaced or revoked. Listener stopped."
                        requestStop()
                        break
                    }
                    lastSuccessfulHeartbeat = SystemClock.elapsedRealtime()
                } catch (error: Exception) {
                    val elapsed = SystemClock.elapsedRealtime() - lastSuccessfulHeartbeat
                    android.util.Log.w(TAG, "Gateway lease heartbeat failed; fail-closed timer is active.", error)
                    if (elapsed >= MAX_HEARTBEAT_GAP_MS) {
                        lastStatusMessage = "Gateway lease could not be renewed. Listener stopped safely."
                        requestStop()
                        break
                    }
                }
            }
        }
    }

    private fun requestStop() {
        stopping.set(true)
        leaseJob?.cancel()
        val handle = nativeHandle
        if (handle != 0L) {
            try {
                NativeGatewayBridge.stop(handle)
            } catch (error: Exception) {
                android.util.Log.e(TAG, "Could not request gateway shutdown.", error)
            }
        }
    }

    override fun onDestroy() {
        requestStop()
        serviceScope.cancel()
        worker.shutdown()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "ONEWIFI home gateway",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Shows when the experimental ONEWIFI gateway engine is running."
            }
            getSystemService(NotificationManager::class.java).createNotificationChannel(channel)
        }
    }

    private fun buildNotification(): Notification {
        val openApp = Intent(this, MainActivity::class.java)
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            openApp,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setContentTitle("ONEWIFI gateway")
            .setContentText("Gateway role monitored. Traffic forwarding is not verified.")
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        @Volatile private var activeNativeHandle: Long = 0L
        private val serviceActive = AtomicBoolean(false)
        @Volatile private var lastStatusMessage: String = "Experimental UDP listener has not been started."

        fun statusMessage(): String {
            val handle = activeNativeHandle
            if (handle == 0L) return lastStatusMessage
            return try {
                NativeGatewayBridge.status(handle).also { lastStatusMessage = it }
            } catch (_: Exception) {
                "Status unavailable — gateway engine may have stopped."
            }
        }

        private const val TAG = "ONEWIFI-Gateway"
        private const val CHANNEL_ID = "onewifi_gateway"
        private const val NOTIFICATION_ID = 7301
        private const val ACTION_START = "com.onewifi.privateapp.GATEWAY_START"
        private const val ACTION_STOP = "com.onewifi.privateapp.GATEWAY_STOP"
        private const val ONEWIFI_SERVICE_URL = "https://product-import-website.vercel.app"
        private const val HEARTBEAT_INTERVAL_MS = 30_000L
        // The server lease is 90 seconds. Stop locally after 60 seconds without
        // a successful renewal so a stale bridge cannot outlive its lease.
        private const val MAX_HEARTBEAT_GAP_MS = 60_000L
        private const val EGRESS_POLL_INTERVAL_MS = 75L
        private const val MAX_CONCURRENT_EGRESS_SOCKET_CREATIONS = 16
        private const val PEER_REVOCATION_POLL_INTERVAL_MS = 10_000L

        @Volatile private var pendingConfig: String? = null

        private fun takePendingConfig(): String? = synchronized(this) {
            val config = pendingConfig
            pendingConfig = null
            config
        }

        /** Start lease + home-Wi-Fi monitoring without requiring a peer queue. */
        fun startMonitoring(context: Context) {
            startInternal(context, "")
        }

        /** Must be called from a visible Activity after owner approval and peer config validation. */
        fun start(context: Context, privateConfigToml: String) {
            require(privateConfigToml.isNotBlank()) { "Gateway configuration is required." }
            startInternal(context, privateConfigToml)
        }

        private fun startInternal(context: Context, config: String) {
            synchronized(this) {
                if (serviceActive.get()) return
                check(pendingConfig == null) { "A gateway start request is already pending." }
                pendingConfig = config
            }
            val intent = Intent(context, GatewayForegroundService::class.java).setAction(ACTION_START)
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    context.startForegroundService(intent)
                } else {
                    context.startService(intent)
                }
            } catch (error: Exception) {
                synchronized(this) { pendingConfig = null }
                throw error
            }
        }

        fun stop(context: Context) {
            context.startService(
                Intent(context, GatewayForegroundService::class.java).setAction(ACTION_STOP)
            )
        }
    }
}
