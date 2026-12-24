package org.kysecurity.messages

import android.database.Cursor
import android.provider.OpenableColumns
import java.lang.reflect.Proxy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DocumentSizeTest {
    /** What a storage app answers: [columns], one row of values, or no row. */
    private fun answer(columns: List<String>, row: List<Any?>?): Cursor {
        val call = { name: String, args: Array<Any?>? ->
            val cell = { row!![args!![0] as Int] }
            when (name) {
                "getColumnIndex" -> columns.indexOf(args!![0])
                "moveToFirst" -> row != null
                "getType" -> when (cell()) {
                    null -> Cursor.FIELD_TYPE_NULL
                    is Long -> Cursor.FIELD_TYPE_INTEGER
                    else -> Cursor.FIELD_TYPE_STRING
                }
                "isNull" -> cell() == null
                "getLong" -> cell() as? Long ?: 0L // as Android reads a text without a number
                else -> error(name)
            }
        }
        return Proxy.newProxyInstance(javaClass.classLoader, arrayOf(Cursor::class.java)) { _, m, args -> call(m.name, args) } as Cursor
    }

    @Test
    fun onlyAStatedSizeCounts() {
        val size = OpenableColumns.SIZE
        assertEquals(0L, answer(listOf(size), listOf(0L)).documentSize())
        assertEquals(12L, answer(listOf("document_id", size), listOf("primary:photo.jpg", 12L)).documentSize())
        assertNull("another column came instead", answer(listOf("document_id"), listOf("primary:photo.jpg")).documentSize())
        assertNull("a text", answer(listOf(size), listOf("unknown")).documentSize())
        assertNull("no value", answer(listOf(size), listOf(null)).documentSize())
        assertNull("no row", answer(listOf(size), null).documentSize())
    }
}
