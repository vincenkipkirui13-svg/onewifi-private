package com.onewifi.privateapp

import org.junit.Assert.*
import org.junit.Test

class BoundedEgressFlowRegistryTest {
    private class Resource : AutoCloseable {
        var closeCount = 0
        override fun close() { closeCount++ }
    }

    @Test fun registersAndFindsOnlyThePeerFlowPair() {
        val registry = BoundedEgressFlowRegistry<Resource>()
        val resource = Resource()
        registry.activateNetwork(1)
        registry.register("peer-a", "flow-1", 1, resource)
        assertSame(resource, registry.find("peer-a", "flow-1"))
        assertNull(registry.find("peer-b", "flow-1"))
        assertEquals(1, registry.size())
        registry.close()
    }

    @Test fun enforcesGlobalAndPerPeerLimitsWithoutEvictingExistingFlows() {
        val registry = BoundedEgressFlowRegistry<Resource>(3, 2)
        registry.activateNetwork(7)
        val a1 = Resource()
        val a2 = Resource()
        val b1 = Resource()
        registry.register("peer-a", "a1", 7, a1)
        registry.register("peer-a", "a2", 7, a2)
        registry.register("peer-b", "b1", 7, b1)
        assertFails { registry.register("peer-a", "a3", 7, Resource()) }
        assertFails { registry.register("peer-c", "c1", 7, Resource()) }
        assertEquals(3, registry.size())
        assertEquals(0, a1.closeCount)
        assertEquals(0, a2.closeCount)
        assertEquals(0, b1.closeCount)
        registry.close()
    }

    @Test fun duplicateFlowCannotReplaceAnOwnedSocket() {
        val registry = BoundedEgressFlowRegistry<Resource>()
        registry.activateNetwork(2)
        val first = Resource()
        val second = Resource()
        registry.register("peer-a", "flow", 2, first)
        assertFails { registry.register("peer-a", "flow", 2, second) }
        assertSame(first, registry.find("peer-a", "flow"))
        assertEquals(0, first.closeCount)
        assertEquals(0, second.closeCount)
        registry.close()
    }

    @Test fun peerRevocationClosesOnlyThatPeersSockets() {
        val registry = BoundedEgressFlowRegistry<Resource>()
        registry.activateNetwork(3)
        val a = Resource()
        val b = Resource()
        registry.register("peer-a", "a", 3, a)
        registry.register("peer-b", "b", 3, b)
        assertEquals(1, registry.revokePeer("peer-a"))
        assertEquals(1, a.closeCount)
        assertEquals(0, b.closeCount)
        assertNull(registry.find("peer-a", "a"))
        assertSame(b, registry.find("peer-b", "b"))
        registry.close()
        assertEquals(1, b.closeCount)
    }

    @Test fun networkChangeClosesAllOldSocketsAndRejectsStaleGeneration() {
        val registry = BoundedEgressFlowRegistry<Resource>()
        val old = Resource()
        val current = Resource()
        registry.activateNetwork(10)
        registry.register("peer-a", "old", 10, old)
        registry.activateNetwork(11)
        assertEquals(1, old.closeCount)
        assertFails { registry.register("peer-a", "stale", 10, Resource()) }
        registry.register("peer-a", "new", 11, current)
        assertSame(current, registry.find("peer-a", "new"))
        registry.close()
        assertEquals(1, current.closeCount)
    }

    @Test fun removeAndCloseAreIdempotentAndCloseEveryResource() {
        val registry = BoundedEgressFlowRegistry<Resource>()
        registry.activateNetwork(4)
        val a = Resource()
        val b = Resource()
        registry.register("peer-a", "a", 4, a)
        registry.register("peer-b", "b", 4, b)
        assertTrue(registry.remove("peer-a", "a"))
        assertFalse(registry.remove("peer-a", "a"))
        registry.close()
        registry.close()
        assertEquals(1, a.closeCount)
        assertEquals(1, b.closeCount)
        assertEquals(0, registry.size())
        assertNull(registry.find("peer-b", "b"))
    }

    @Test fun rejectsInvalidIdentifiersAndInactiveNetworkGeneration() {
        val registry = BoundedEgressFlowRegistry<Resource>()
        registry.activateNetwork(1)
        listOf("", "  ", "x".repeat(129)).forEach { peer ->
            assertFails { registry.register(peer, "flow", 1, Resource()) }
        }
        assertFails { registry.register("peer", "flow", 2, Resource()) }
        assertEquals(0, registry.size())
        registry.close()
    }

    @Test fun closeFailureDoesNotPreventCleanupOfOtherFlows() {
        val registry = BoundedEgressFlowRegistry<AutoCloseable>()
        registry.activateNetwork(5)
        var secondClosed = false
        registry.register("peer-a", "bad", 5, AutoCloseable { throw IllegalStateException("close failed") })
        registry.register("peer-b", "good", 5, AutoCloseable { secondClosed = true })
        registry.close()
        assertTrue(secondClosed)
        assertEquals(0, registry.size())
    }

    private fun assertFails(block: () -> Unit) {
        try {
            block()
            fail("Expected validation to reject the operation.")
        } catch (_: IllegalArgumentException) {
            // Expected.
        }
    }
}
