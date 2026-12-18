package com.onewifi.privateapp

/**
 * Narrow JNI boundary for the experimental userspace gateway.
 *
 * The native engine is an experimental multi-peer shared UDP listener prototype.
 * It does not forward inner packets to the internet yet. run() blocks until
 * the engine exits or stop() is requested. Call run() on a dedicated worker
 * thread, then call destroy() only after run() has returned. Never log the
 * TOML passed to configure(), because it contains the gateway private key.
 */
internal object NativeGatewayBridge {
    @Volatile
    private var loadFailure: String? = null

    val isAvailable: Boolean
        get() = loadLibrary()

    @Synchronized
    private fun loadLibrary(): Boolean {
        if (loadFailure != null) return false
        return try {
            System.loadLibrary("onewifi_gateway")
            true
        } catch (error: UnsatisfiedLinkError) {
            loadFailure = "Native gateway library is not installed in this build."
            false
        } catch (error: SecurityException) {
            loadFailure = "Android blocked loading the native gateway library."
            false
        }
    }

    fun unavailableReason(): String =
        loadFailure ?: "Native gateway library is not available."

    private fun requireLibrary() {
        check(loadLibrary()) { unavailableReason() }
    }

    fun create(): Long {
        requireLibrary()
        return nativeCreate()
    }

    fun configure(handle: Long, tomlConfig: String) {
        requireLibrary()
        require(handle != 0L) { "Gateway engine handle is invalid." }
        val error = nativeSetConfig(handle, tomlConfig)
        check(error == null) { error ?: "Native gateway configuration failed." }
    }

    fun run(handle: Long, socketFileDescriptor: Int): String? {
        requireLibrary()
        require(handle != 0L) { "Gateway engine handle is invalid." }
        require(socketFileDescriptor >= 0) { "Gateway UDP socket descriptor is invalid." }
        return try {
            nativeRun(handle, socketFileDescriptor)
        } catch (error: UnsatisfiedLinkError) {
            // If JNI symbol resolution failed, native code never adopted the descriptor.
            android.os.ParcelFileDescriptor.adoptFd(socketFileDescriptor).close()
            throw error
        }
    }

    fun nextEgressRequest(handle: Long): String? {
        requireLibrary()
        require(handle != 0L) { "Gateway engine handle is invalid." }
        return nativeNextEgressRequest(handle)
    }

    fun submitEgressSocket(handle: Long, requestId: Long, networkGeneration: Long, socketFileDescriptor: Int) {
        requireLibrary()
        require(handle != 0L) { "Gateway engine handle is invalid." }
        require(socketFileDescriptor >= 0) { "UDP egress socket descriptor is invalid." }
        val error = nativeSubmitEgressSocket(handle, requestId, networkGeneration, socketFileDescriptor)
        check(error == null) { error ?: "Native gateway rejected the UDP socket." }
    }

    fun addPeer(handle: Long, peerPublicKey: String, assignedAddress: String) {
        requireLibrary()
        require(handle != 0L) { "Gateway engine handle is invalid." }
        require(peerPublicKey.length == 44 && peerPublicKey.endsWith("=")) {
            "Peer public key is invalid."
        }
        require(assignedAddress.endsWith("/32")) { "Peer address must be a reserved /32 address." }
        val hostAddress = assignedAddress.removeSuffix("/32")
        val octets = hostAddress.split(".")
        val host = octets.getOrNull(3)?.toIntOrNull() ?: -1
        require(octets.size == 4 && octets.all { part ->
            part.toIntOrNull()?.let { it in 0..255 } == true
        } && octets[0] == "10" && octets[1] == "77" && octets[2] == "0" &&
            host in 2..254 && octets[3] == host.toString()) {
            "Peer address is outside the reserved ONEWIFI pool."
        }
        val error = nativeAddPeer(handle, peerPublicKey, hostAddress)
        check(error == null) { error ?: "Native gateway could not install this peer." }
    }

    fun revokePeer(handle: Long, peerPublicKey: String) {
        requireLibrary()
        require(handle != 0L) { "Gateway engine handle is invalid." }
        require(peerPublicKey.isNotBlank() && peerPublicKey.length <= 128) { "Peer public key is invalid." }
        val error = nativeRevokePeer(handle, peerPublicKey)
        check(error == null) { error ?: "Native gateway could not revoke this peer." }
    }

    fun updateNetworkGeneration(handle: Long, networkGeneration: Long) {
        requireLibrary()
        require(handle != 0L) { "Gateway engine handle is invalid." }
        require(networkGeneration > 0L) { "Home Wi-Fi generation is invalid." }
        val error = nativeUpdateNetworkGeneration(handle, networkGeneration)
        check(error == null) { error ?: "Native gateway rejected the network generation." }
    }

    fun status(handle: Long): String {
        requireLibrary()
        require(handle != 0L) { "Gateway engine handle is invalid." }
        return nativeStatus(handle)
    }

    fun stop(handle: Long) {
        if (handle == 0L || !loadLibrary()) return
        val error = nativeStop(handle)
        check(error == null) { error ?: "Could not stop the native gateway." }
    }

    /** Call only after run(handle) has returned. */
    fun destroy(handle: Long) {
        if (handle == 0L || !loadLibrary()) return
        nativeDestroy(handle)
    }

    private external fun nativeCreate(): Long
    private external fun nativeSetConfig(handle: Long, tomlConfig: String): String?
    private external fun nativeRun(handle: Long, socketFileDescriptor: Int): String?
    private external fun nativeNextEgressRequest(handle: Long): String?
    private external fun nativeSubmitEgressSocket(handle: Long, requestId: Long, networkGeneration: Long, socketFileDescriptor: Int): String?
    private external fun nativeUpdateNetworkGeneration(handle: Long, networkGeneration: Long): String?
    private external fun nativeAddPeer(handle: Long, peerPublicKey: String, assignedAddress: String): String?
    private external fun nativeRevokePeer(handle: Long, peerPublicKey: String): String?
    private external fun nativeStatus(handle: Long): String
    private external fun nativeStop(handle: Long): String?
    private external fun nativeDestroy(handle: Long)
}
