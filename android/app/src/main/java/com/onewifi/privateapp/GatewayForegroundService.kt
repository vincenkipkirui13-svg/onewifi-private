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
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Explicitly started, process-local owner gateway runner.
 *
 * Configuration is passed in memory from the foreground Activity; it is never
 * placed in an Intent extra, persisted, or logged because it contains a private key.
 * The native UDP listener is experimental and can be started from the home-mode
 * screen with a short-lived verifier challenge. No inner traffic is forwarded yet.
 */
internal class GatewayForegroundService : Service() {
    private val worker = Executors.newSingleThreadExecutor()
    private val stopping = AtomicBoolean(false)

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
                startAsForeground()
                worker.execute { runGateway(config, startId) }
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
        try {
            check(!stopping.get()) { "Gateway start was cancelled." }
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
                try {
                    NativeGatewayBridge.stop(handle)
                } catch (error: Exception) {
                    android.util.Log.e(TAG, "Could not stop gateway after home-network loss.", error)
                }
            }
            networkMonitor.start()
            // Ownership transfers to Rust at JNI entry; Rust closes the descriptor on exit.
            val socketFd = pendingSocketFd
            pendingSocketFd = -1
            val failure = NativeGatewayBridge.run(handle, socketFd)
            lastStatusMessage = if (failure.isNullOrBlank()) "Stopped" else "Failed — $failure"
            if (!failure.isNullOrBlank()) {
                android.util.Log.e(TAG, "Native gateway stopped with an error: $failure")
            }
        } catch (error: Exception) {
            // Do not include configuration or key material in diagnostics.
            lastStatusMessage = "Failed — gateway engine could not start; check protected diagnostics."
            android.util.Log.e(TAG, "Gateway engine could not start or continue.", error)
        } finally {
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
            stopSelf(startId)
        }
    }

    private fun requestStop() {
        stopping.set(true)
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
            .setContentText("Experimental gateway engine starting. Traffic readiness is not verified.")
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .build()
    }

    companion object {
        @Volatile
        private var activeNativeHandle: Long = 0L
        @Volatile
        private var lastStatusMessage: String = "Experimental UDP listener has not been started."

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

        @Volatile
        private var pendingConfig: String? = null

        private fun takePendingConfig(): String? = synchronized(this) {
            val config = pendingConfig
            pendingConfig = null
            config
        }

        /**
         * Must be called from a visible Activity after owner approval and authenticated
         * short-lived peer configuration have been validated locally.
         */
        fun start(context: Context, privateConfigToml: String) {
            require(privateConfigToml.isNotBlank()) { "Gateway configuration is required." }
            synchronized(this) {
                check(pendingConfig == null) { "A gateway start request is already pending." }
                pendingConfig = privateConfigToml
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
