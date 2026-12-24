package org.kysecurity.messages.storage

import org.junit.Assert.assertEquals
import org.junit.Test

class CallAddressKeyTest {
    @Test
    fun eachPersonOnEachServerIsToldForThemselves() {
        val keys = listOf(
            callAddressKey("https://chat.example.com", "u-1"),
            callAddressKey("https://chat.example.com", "u-2"),
            callAddressKey("https://other.example.com", "u-1"),
        )
        assertEquals(3, keys.toSet().size)
        assertEquals(keys[0], callAddressKey("https://chat.example.com", "u-1"))
    }
}
