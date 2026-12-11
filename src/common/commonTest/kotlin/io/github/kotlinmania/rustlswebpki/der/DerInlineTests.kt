// port-lint: tests der.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustlswebpki.der

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

internal fun bytesReader(bytes: List<UByte>): Reader = Reader.new(Input.from(bytes))

// infallible.
public val EXAMPLE_TAG: UByte = Tag.Sequence.value.toUByte()

public class DerInlineTests {
    @kotlin.test.Test
    public fun testOptionalBoolean() {
        // Empty input results in false
        check(!Boolean.fromDer(bytesReader(listOf())).unwrap())
        // Optional, so another data type results in false
        check(!Boolean.fromDer(bytesReader(listOf(0x05u.toUByte(), 0x00u.toUByte()))).unwrap())
        // Only 0x00 and 0xff are accepted values
        check((Result.Err(Error.BadDer)).rustEquals(Boolean.fromDer(bytesReader(listOf(0x01u.toUByte(), 0x01u.toUByte(), 0x42u.toUByte())))))
        // True
        check(Boolean.fromDer(bytesReader(listOf(0x01u.toUByte(), 0x01u.toUByte(), 0xffu.toUByte()))).unwrap())
        // False
        check(!Boolean.fromDer(bytesReader(listOf(0x01u.toUByte(), 0x01u.toUByte(), 0x00u.toUByte()))).unwrap())
    }

    @kotlin.test.Test
    public fun testBitStringWithNoUnusedBits() {
        // Unexpected type
        check(bitStringWithNoUnusedBits(bytesReader(listOf(0x01u.toUByte(), 0x01u.toUByte(), 0xffu.toUByte()))).unwrapErr() == Error.TrailingData(DerTypeId.BitString))
        // Unexpected nonexistent type
        check(bitStringWithNoUnusedBits(bytesReader(listOf(0x42u.toUByte(), 0xffu.toUByte(), 0xffu.toUByte()))).unwrapErr() == Error.TrailingData(DerTypeId.BitString))
        // Unexpected empty input
        check(bitStringWithNoUnusedBits(bytesReader(listOf())).unwrapErr() == Error.TrailingData(DerTypeId.BitString))
        // Valid input with non-zero unused bits
        check(bitStringWithNoUnusedBits(bytesReader(listOf(0x03u.toUByte(), 0x03u.toUByte(), 0x04u.toUByte(), 0x12u.toUByte(), 0x34u.toUByte()))).unwrapErr() == Error.BadDer)
        // Valid input
        check(bitStringWithNoUnusedBits(bytesReader(listOf(0x03u.toUByte(), 0x03u.toUByte(), 0x00u.toUByte(), 0x12u.toUByte(), 0x34u.toUByte()))).unwrap().asSliceLessSafe() == listOf(0x12, 0x34))
    }

    @kotlin.test.Test
    public fun readTagAndGetValueDefaultLimit() {
        val inputs = listOf(ubyteArrayOf(EXAMPLE_TAG, 0x83u.toUByte(), 0xFFu.toUByte(), 0xFFu.toUByte(), 0xFFu.toUByte()).asList(), ubyteArrayOf(EXAMPLE_TAG, 0x84u.toUByte(), 0xFFu.toUByte(), 0xFFu.toUByte(), 0xFFu.toUByte(), 0xFFu.toUByte()).asList())
        for (input in inputs) {
            val bytes = Reader.new(Input.from(input))
            // readTagAndGetValue should reject DER with encoded lengths larger than two
            // bytes as BadDer.
            check(run {
                val matchVal = readTagAndGetValue(bytes)
                when {
                    matchVal is Result.Err && matchVal.errValue() == Error.BadDer -> true
                    else -> false
                }
            })
        }
    }

    @kotlin.test.Test
    public fun readTagAndGetValueLimitedHighForm() {
        val bytes = Reader.new(Input.from(listOf(0xFF)))
        // readTagAndGetValueLimitedHighForm should reject DER with "high tag number form" tags.
        check(run {
            val matchVal = readTagAndGetValueLimited(bytes, LONG_FORM_LEN_TWO_BYTES_MAX)
            when {
                matchVal is Result.Err && matchVal.errValue() == Error.BadDer -> true
                else -> false
            }
        })
    }

    @kotlin.test.Test
    public fun readTagAndGetValueLimitedNonCanonical() {
        val inputs =
            listOf(
                ubyteArrayOf(EXAMPLE_TAG, 0x81u.toUByte(), 0x01u.toUByte()).asList(),
                ubyteArrayOf(EXAMPLE_TAG, 0x82u.toUByte(), 0x00u.toUByte(), 0x01u.toUByte()).asList(),
                ubyteArrayOf(EXAMPLE_TAG, 0x83u.toUByte(), 0x00u.toUByte(), 0x00u.toUByte(), 0x01u.toUByte()).asList(),
                ubyteArrayOf(EXAMPLE_TAG, 0x84u.toUByte(), 0x00u.toUByte(), 0x00u.toUByte(), 0x00u.toUByte(), 0x01u.toUByte()).asList(),
            )
        for (input in inputs) {
            val bytes = Reader.new(Input.from(input))
            // readTagAndGetValueLimited should reject DER with non-canonical lengths.
            check(run {
                val matchVal = readTagAndGetValueLimited(bytes, LONG_FORM_LEN_TWO_BYTES_MAX)
                when {
                    matchVal is Result.Err && matchVal.errValue() == Error.BadDer -> true
                    else -> false
                }
            })
        }
    }

    @kotlin.test.Test
    public fun misencodedBitStringFlags() {
        val badPaddingExample = Input.from(listOf(0x08, 0x06))
        check(run {
            val matchVal = bitStringFlags(badPaddingExample)
            when {
                matchVal is Result.Err && matchVal.errValue() == Error.BadDer -> true
                else -> false
            }
        })
        val badPaddingExample1 = Input.from(listOf(0x01))
        check(run {
            val matchVal1 = bitStringFlags(badPaddingExample1)
            when {
                matchVal1 is Result.Err && matchVal1.errValue() == Error.BadDer -> true
                else -> false
            }
        })
        // invalid padding for empty set
        for (pad in 1..255) {
            check((bitStringFlags(Input.from(intArrayOf(pad))).err()).rustEquals(Error.BadDer))
        }
    }

    @kotlin.test.Test
    public fun validBitStringFlags() {
        val exampleKeyUsage = Input.from(listOf(0x01, 0x06))
        val res = bitStringFlags(exampleKeyUsage).unwrap()
        check(!res.bitSet(0))
        check(!res.bitSet(1))
        check(!res.bitSet(2))
        check(!res.bitSet(3))
        check(!res.bitSet(4))
        // NB: Bits 5 and 6 should be set.
        check(res.bitSet(5))
        check(res.bitSet(6))
        check(!res.bitSet(7))
        check(!res.bitSet(8))
        // Bits outside the range of values shouldn't be considered set.
        check(!res.bitSet(256))
    }

    @kotlin.test.Test
    public fun emptyBitStringFlags() {
        val bs = bitStringFlags(Input.from(listOf(0x00))).unwrap()
        // all bits are unset
        for (b in 0 until 256) {
            check(!bs.bitSet(b))
        }
    }

    @kotlin.test.Test
    public fun mispaddedBitStringFlags() {
        check((bitStringFlags(Input.from(listOf(0x04, 0xff))).err()).rustEquals(Error.BadDer))
    }

    @kotlin.test.Test
    public fun testSmallNonnegativeInteger() {
        for (value in 0..127) {
            val data = ubyteArrayOf(Tag.Integer.into(), 1u.toUByte(), value.toUByte())
            val rd = Reader.new(Input.from(data))
            check((UByte.fromDer(rd)).rustEquals(Result.Ok(value)))
        }
        for (value1 in 128..255) {
            val data1 = ubyteArrayOf(Tag.Integer.into(), 2u.toUByte(), 0x00u.toUByte(), value1.toUByte())
            val rd1 = Reader.new(Input.from(data1))
            check((UByte.fromDer(rd1)).rustEquals(Result.Ok(value1)))
        }
        // not an integer
        check((UByte.fromDer(Reader.new(Input.from(ubyteArrayOf(Tag.Sequence.into(), 1u.toUByte(), 1u.toUByte()))))).rustEquals(Result.Err(Error.BadDer)))
        // negative
        check((UByte.fromDer(Reader.new(Input.from(ubyteArrayOf(Tag.Integer.into(), 1u.toUByte(), 0xffu.toUByte()))))).rustEquals(Result.Err(Error.BadDer)))
        // positive but too large
        check((UByte.fromDer(Reader.new(Input.from(ubyteArrayOf(Tag.Integer.into(), 2u.toUByte(), 0x01u.toUByte(), 0x00u.toUByte()))))).rustEquals(Result.Err(Error.BadDer)))
        // unnecessary leading zero
        check((UByte.fromDer(Reader.new(Input.from(ubyteArrayOf(Tag.Integer.into(), 2u.toUByte(), 0x00u.toUByte(), 0x05u.toUByte()))))).rustEquals(Result.Err(Error.BadDer)))
        // truncations
        check((UByte.fromDer(Reader.new(Input.from(listOf())))).rustEquals(Result.Err(Error.BadDer)))
        check((UByte.fromDer(Reader.new(Input.from(ubyteArrayOf(Tag.Integer.into()))))).rustEquals(Result.Err(Error.BadDer)))
        check((UByte.fromDer(Reader.new(Input.from(ubyteArrayOf(Tag.Integer.into(), 1u.toUByte()))))).rustEquals(Result.Err(Error.BadDer)))
        check((UByte.fromDer(Reader.new(Input.from(ubyteArrayOf(Tag.Integer.into(), 2u.toUByte(), 0u.toUByte()))))).rustEquals(Result.Err(Error.BadDer)))
    }
}
