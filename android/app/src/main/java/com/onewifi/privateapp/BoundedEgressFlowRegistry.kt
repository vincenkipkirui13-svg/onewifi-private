package com.onewifi.privateapp

/**
 * Bounded owner for outbound socket resources while native flow integration is
 * being completed. A flow is keyed by authenticated peer plus opaque flow ID.
 * Changing the selected network generation closes every existing socket.
 */
internal class BoundedEgressFlowRegistry<T : AutoCloseable>(
    private val maxTotalFlows: Int = DEFAULT_MAX_TOTAL_FLOWS,
    private val maxFlowsPerPeer: Int = DEFAULT_MAX_FLOWS_PER_PEER
) : AutoCloseable {
    private data class Key(val peerId: String, val flowId: String)
    private data class Entry<T>(val networkGeneration: Long, val resource: T)
    private val entries = LinkedHashMap<Key, Entry<T>>()
    private var activeNetworkGeneration: Long? = null
    private var closed = false

    init {
        require(maxTotalFlows in 1..HARD_MAX_TOTAL_FLOWS)
        require(maxFlowsPerPeer in 1..maxTotalFlows)
    }

    @Synchronized
    fun activateNetwork(generation: Long) {
        check(!closed) { "Egress registry is closed." }
        require(generation >= 0) { "Network generation is invalid." }
        if (activeNetworkGeneration != generation) {
            closeEntries { true }
            activeNetworkGeneration = generation
        }
    }

    @Synchronized
    fun register(peerId: String, flowId: String, generation: Long, resource: T) {
        check(!closed) { "Egress registry is closed." }
        validateIdentifier(peerId, "Peer")
        validateIdentifier(flowId, "Flow")
        require(activeNetworkGeneration == generation) {
            "Socket belongs to an inactive home-network generation."
        }
        val key = Key(peerId, flowId)
        require(!entries.containsKey(key)) { "Egress flow is already registered." }
        val peerCount = entries.keys.count { it.peerId == peerId }
        require(entries.size < maxTotalFlows) { "Global egress flow limit reached." }
        require(peerCount < maxFlowsPerPeer) { "Per-peer egress flow limit reached." }
        entries[key] = Entry(generation, resource)
    }

    /** The registry retains ownership; callers must not close the returned resource. */
    @Synchronized
    fun find(peerId: String, flowId: String): T? =
        if (closed) null else entries[Key(peerId, flowId)]?.resource

    @Synchronized
    fun remove(peerId: String, flowId: String): Boolean {
        val entry = entries.remove(Key(peerId, flowId)) ?: return false
        closeQuietly(entry.resource)
        return true
    }

    @Synchronized
    fun revokePeer(peerId: String): Int = closeEntries { it.peerId == peerId }

    @Synchronized
    fun closeNetwork(generation: Long): Int {
        if (activeNetworkGeneration != generation) return 0
        val count = closeEntries { true }
        activeNetworkGeneration = null
        return count
    }

    @Synchronized
    fun size(): Int = entries.size

    @Synchronized
    override fun close() {
        if (closed) return
        closeEntries { true }
        activeNetworkGeneration = null
        closed = true
    }

    private fun closeEntries(predicate: (Key) -> Boolean): Int {
        val keys = entries.keys.filter(predicate)
        keys.forEach { key -> entries.remove(key)?.let { closeQuietly(it.resource) } }
        return keys.size
    }

    private fun validateIdentifier(value: String, label: String) {
        require(value.isNotBlank() && value.toByteArray(Charsets.UTF_8).size <= MAX_IDENTIFIER_BYTES) {
            "$label identifier is invalid."
        }
    }

    private fun closeQuietly(resource: T) {
        try { resource.close() } catch (_: Exception) { /* continue cleanup */ }
    }

    companion object {
        const val DEFAULT_MAX_TOTAL_FLOWS = 16
        const val DEFAULT_MAX_FLOWS_PER_PEER = 4
        const val HARD_MAX_TOTAL_FLOWS = 64
        const val MAX_IDENTIFIER_BYTES = 128
    }
}
