package com.onewifi.privateapp

import android.content.Context
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import com.wireguard.android.backend.Backend
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicReference

/**
 * Process-wide, serialized adapter for the official WireGuard backend.
 *
 * This controller is deliberately not called by the app UI yet. The data plane
 * is not ready, so adding this adapter must not start a tunnel automatically.
 * A future explicit user action may call start() only after gateway forwarding
 * and end-to-end safety checks are complete.
 */
internal class RemoteWireGuardTunnelController private constructor(
    context: Context,
    private val backend: Backend = GoBackend(context.applicationContext)
) {
    private val appContext = context.applicationContext
    private val worker = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "onewifi-wireguard-control").apply { isDaemon = true }
    }
    private val mainHandler = Handler(Looper.getMainLooper())
    private val tunnel = RemoteTunnel()

    fun state(): Tunnel.State = tunnel.state()

    /**
     * Explicit activation entry point. It refuses to start unless Android VPN
     * consent is already present. The backend call runs off the main thread.
     */
    fun start(config: Config, callback: (TunnelOperationResult) -> Unit) {
        worker.execute {
            val result = try {
                if (VpnService.prepare(appContext) != null) {
                    TunnelOperationResult(
                        success = false,
                        state = tunnel.state(),
                        message = "Android VPN permission is required before a tunnel can start."
                    )
                } else {
                    val state = backend.setState(tunnel, Tunnel.State.UP, config)
                    TunnelOperationResult(
                        success = state == Tunnel.State.UP,
                        state = state,
                        message = if (state == Tunnel.State.UP) {
                            "WireGuard backend reports the tunnel as active. Internet forwarding is not verified."
                        } else {
                            "WireGuard backend did not bring the tunnel up."
                        }
                    )
                }
            } catch (error: Exception) {
                TunnelOperationResult(
                    success = false,
                    state = tunnel.state(),
                    message = error.message ?: "WireGuard tunnel start failed."
                )
            }
            mainHandler.post { callback(result) }
        }
    }

    /** Stops only this controller's named tunnel, serialized with start(). */
    fun stop(callback: (TunnelOperationResult) -> Unit) {
        worker.execute {
            val result = try {
                val state = backend.setState(tunnel, Tunnel.State.DOWN, null)
                TunnelOperationResult(
                    success = state == Tunnel.State.DOWN,
                    state = state,
                    message = if (state == Tunnel.State.DOWN) {
                        "WireGuard tunnel stopped."
                    } else {
                        "WireGuard backend did not confirm tunnel shutdown."
                    }
                )
            } catch (error: Exception) {
                TunnelOperationResult(
                    success = false,
                    state = tunnel.state(),
                    message = error.message ?: "WireGuard tunnel stop failed."
                )
            }
            mainHandler.post { callback(result) }
        }
    }

    private class RemoteTunnel : Tunnel {
        private val currentState = AtomicReference(Tunnel.State.DOWN)

        override fun getName(): String = TUNNEL_NAME

        override fun onStateChange(newState: Tunnel.State) {
            currentState.set(newState)
        }

        fun state(): Tunnel.State = currentState.get()

        companion object {
            private const val TUNNEL_NAME = "onewifi-remote"
        }
    }

    companion object {
        @Volatile
        private var instance: RemoteWireGuardTunnelController? = null

        /** One GoBackend instance per app process, as required by its state model. */
        fun get(context: Context): RemoteWireGuardTunnelController =
            instance ?: synchronized(this) {
                instance ?: RemoteWireGuardTunnelController(context.applicationContext)
                    .also { instance = it }
            }
    }
}

internal data class TunnelOperationResult(
    val success: Boolean,
    val state: Tunnel.State,
    val message: String
)
