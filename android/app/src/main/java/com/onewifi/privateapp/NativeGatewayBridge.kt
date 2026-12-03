package com.onewifi.privateapp

/**
 * Narrow JNI boundary for the experimental userspace gateway.
 *
 * The native engine is a one-peer proof of concept. It must only be invoked
 * from a dedicated worker thread; run() blocks until the engine exits or
 * stop() is requested. Never log the TOML passed to configure(), because it
 * contains the gateway private key.
 */
internal object NativeGatewayBridge {
    @Volatile
    private var loadFailure: String? = null

    val isAvailable: Boolean
        get() = loadFailure == null && loadLibrary()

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

    /**
     * Blocking call. Run on Dispatchers.IO or a dedicated executor, never on
     * the Android main thread. A null return means stop() was requested.
     */
    fun run(handle: Long): String? {
        requireLibrary()
        require(handle != 0L) { "Gateway engine handle is invalid." }
        return nativeRun(handle)
    }

    fun stopAndDestroy(handle: Long) {
        if (handle == 0L || !loadLibrary()) return
        nativeDestroy(handle)
    }

    private external fun nativeCreate(): Long
    private external fun nativeSetConfig(handle: Long, tomlConfig: String): String?
    private external fun nativeRun(handle: Long): String?
    private external fun nativeDestroy(handle: Long)
}
