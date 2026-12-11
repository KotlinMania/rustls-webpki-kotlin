// port-lint: tests der.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustlswebpki.der

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.alloc.vec.new
import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

// test code.
internal fun derEncodeLength(length: Int): Vec<UByte, Global> =
    if (length < 128) {
        Vec.from(listOf(length.toUByte()), PrimitiveLayouts.U8)
    } else {
        val encoded: Vec<UByte, Global> = Vec.new<UByte>(PrimitiveLayouts.U8)
        var remainingLength = length
        while (remainingLength > 0) {
            val byte = (remainingLength and 0xFF).toUByte()
            encoded.insert(0, byte)
            remainingLength = remainingLength shr 8
        }
        val lengthOctet = encoded.len().toUByte() or 0x80u.toUByte()
        encoded.insert(0, lengthOctet)
        encoded
    }

public class DerAllocInlineTests {
    @kotlin.test.Test
    public fun testAsn1Wrap() {
        // Prepend stuff to `bytes` to put it in a DER SEQUENCE.
        val wrapInSequence = { bytes: List<UByte> -> asn1Wrap(Tag.Sequence, bytes) }
        // Empty slice
        check(Vec.from(listOf(0x30, 0x00)) == wrapInSequence(listOf()))
        // Small size
        check(Vec.from(listOf(0x30, 0x04, 0x00, 0x11, 0x22, 0x33)) == wrapInSequence(listOf(0x00u.toUByte(), 0x11u.toUByte(), 0x22u.toUByte(), 0x33u.toUByte())))
        // Medium size
        val value = Vec.new()
        value.resize(255, 0x12)
        check(Vec.from(listOf(0x30u.toUByte(), 0x81u.toUByte(), 0xffu.toUByte(), 0x12u.toUByte(), 0x12u.toUByte(), 0x12u.toUByte())) == ((wrapInSequence(value.asSlice())).asSlice().subList(0, 6)))
        // Large size
        val value1 = Vec.new()
        value1.resize(4660, 0x12)
        wrapInSequence(value1.asSlice())
        check(Vec.from(listOf(0x30u.toUByte(), 0x82u.toUByte(), 0x12u.toUByte(), 0x34u.toUByte(), 0x12u.toUByte(), 0x12u.toUByte())) == ((wrapInSequence(value1.asSlice())).asSlice().subList(0, 6)))
        // Huge size
        val value2 = Vec.new()
        value2.resize(0xffff, 0x12)
        val result = wrapInSequence(value2.asSlice())
        check(Vec.from(listOf(0x30u.toUByte(), 0x82u.toUByte(), 0xffu.toUByte(), 0xffu.toUByte(), 0x12u.toUByte(), 0x12u.toUByte())) == ((result).asSlice().subList(0, 6)))
        check(result.len() == 0xffff + 4)
        // Gigantic size
        val value3 = Vec.new()
        value3.resize(0x100000, 0x12)
        val result1 = wrapInSequence(value3.asSlice())
        check(Vec.from(listOf(0x30u.toUByte(), 0x83u.toUByte(), 0x10u.toUByte(), 0x00u.toUByte(), 0x00u.toUByte(), 0x12u.toUByte(), 0x12u.toUByte())) == ((result1).asSlice().subList(0, 7)))
        check(result1.len() == 0x100000 + 5)
        // Ludicrous size
        val value4 = Vec.new()
        value4.resize(0x1000000, 0x12)
        val result2 = wrapInSequence(value4.asSlice())
        check(Vec.from(listOf(0x30u.toUByte(), 0x84u.toUByte(), 0x01u.toUByte(), 0x00u.toUByte(), 0x00u.toUByte(), 0x00u.toUByte(), 0x12u.toUByte(), 0x12u.toUByte())) == ((result2).asSlice().subList(0, 8)))
        check(result2.len() == 0x1000000 + 6)
    }

    @kotlin.test.Test
    public fun readTagAndGetValueLimitedLimits() {
        ReadTagAndGetValueLimitedLimitsScope.run()
    }
}

private object ReadTagAndGetValueLimitedLimitsScope {
    public open class Testcase(
        public var input: List<UByte>,
        public var limit: Int,
        public var err: Error?,
    ) {
        public companion object
    }

    internal fun run() {
        val shortInput = listOf(0xFF)
        val shortInputEncoded = listOf(ubyteArrayOf(EXAMPLE_TAG), derEncodeLength(shortInput.size).asSlice(), shortInput).concat()
        val longInput = UByteArray(65537) { 1u.toUByte() }
        val longInputEncoded = listOf(ubyteArrayOf(EXAMPLE_TAG), derEncodeLength(longInput.size).asSlice(), longInput).concat()
        val testcases =
            listOf(
                Testcase(input = shortInputEncoded, limit = 1, err = Error.BadDer),
                Testcase(input = shortInputEncoded, limit = shortInputEncoded.len() + 1, err = null),
                Testcase(input = longInputEncoded, limit = longInput.size, err = Error.BadDer),
                Testcase(input = longInputEncoded, limit = longInput.size + 1, err = null),
            )
        for (tc in testcases) {
            val bytes = Reader.new(Input.from(tc.input))
            val res = readTagAndGetValueLimited(bytes, tc.limit)
            when (val matchVal = tc.err) {
                null -> check(res.isOk())
                else -> {
                    val e = matchVal
                    val actual = res.unwrapErr()
                    check(actual == e)
                }
            }
        }
    }
}
