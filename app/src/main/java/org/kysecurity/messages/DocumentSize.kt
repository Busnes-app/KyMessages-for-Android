package org.kysecurity.messages

import android.database.Cursor
import android.provider.OpenableColumns

/**
 * The size a storage app states, or null if it states none. Some answer with columns nobody asked
 * for, and a text read as a number is 0, which would pass for an empty file.
 */
internal fun Cursor.documentSize(): Long? {
    val column = getColumnIndex(OpenableColumns.SIZE)
    if (column < 0 || !moveToFirst() || getType(column) != Cursor.FIELD_TYPE_INTEGER) return null
    return getLong(column)
}
