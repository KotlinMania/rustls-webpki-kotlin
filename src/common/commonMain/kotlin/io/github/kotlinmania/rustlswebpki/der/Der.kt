// port-lint: source der.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustlswebpki.der

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.alloc.vec.withCapacity
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.convert.num.from
import io.github.kotlinmania.rustlang.core.marker.PhantomData
import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.mem.TransparentTypeLayout
import io.github.kotlinmania.rustlang.core.mem.TypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.splitFirst
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.untrusted.EndOfInput
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

/**
 * Iterator to parse a sequence of DER-encoded values of type `T`.
 */
public open class DerIterator<T>(
    public var reader: Reader,
    public var marker: PhantomData<T>,
) {
    override fun toString(): String = "DerIterator(reader=$reader, marker=$marker)"

    public companion object {
        /**
         * [DerIterator] will consume all of the bytes in `input` reading values of type `T`.
         */
        public fun <T> new(input: Input): DerIterator<T> = DerIterator<T>(reader = Reader.new(input), marker = PhantomData())
    }
}

public fun <T : FromDer<T>> DerIterator<T>.next(fromDerTFn: (Reader) -> Result<T, Error>): Result<T, Error>? = if ((!this.reader.atEnd())) ({ fromDerTFn(this.reader) })() else null

public interface FromDer<T> {
    /**
     * Parse a value of type `Self` from the given DER-encoded input.
     */
    public fun fromDer(reader: Reader): Result<T, Error>

    public val TYPE_ID: DerTypeId
}

public fun <T : FromDer<T>> readAll(input: Input, typeIdTVal: DerTypeId, fromDerTFn: (Reader) -> Result<T, Error>): Result<T, Error> = input.readAll(Error.TrailingData(typeIdTVal), fromDerTFn)

// Copied (and extended) from ring's src/der.rs
public sealed class Tag(
    public val value: UByte,
) {
    public data object Boolean : Tag(0x01u.toUByte())
    public data object Integer : Tag(0x02u.toUByte())
    public data object BitString : Tag(0x03u.toUByte())
    public data object OctetString : Tag(0x04u.toUByte())
    public data object Oid : Tag(0x06u.toUByte())
    public data object Enum : Tag(0x0Au.toUByte())
    public data object Sequence : Tag(CONSTRUCTED or 0x10u.toUByte())

    // 0x30
    public data object UTCTime : Tag(0x17u.toUByte())
    public data object GeneralizedTime : Tag(0x18u.toUByte())
    public data object ContextSpecificConstructed0 : Tag(CONTEXT_SPECIFIC or CONSTRUCTED or 0u.toUByte())
    public data object ContextSpecificConstructed1 : Tag(CONTEXT_SPECIFIC or CONSTRUCTED or 1u.toUByte())
    public data object ContextSpecificConstructed3 : Tag(CONTEXT_SPECIFIC or CONSTRUCTED or 3u.toUByte())

    public fun rustEquals(other: Tag): kotlin.Boolean = this == other

    public fun toByte(): Byte = value.toByte()

    public fun toUByte(): UByte = value

    public fun toShort(): Short = value.toShort()

    public fun toUShort(): UShort = value.toUShort()

    public fun toInt(): Int = value.toInt()

    public fun toUInt(): UInt = value.toUInt()

    public fun toLong(): Long = value.toLong()

    public fun toULong(): ULong = value.toULong()

    public companion object {
        public fun typeLayout(): TypeLayout<Tag> =
            TransparentTypeLayout<Tag, UByte>(PrimitiveLayouts.U8, { discriminant ->
                when (discriminant) {
                    Tag.Boolean.value -> Tag.Boolean
                    Tag.Integer.value -> Tag.Integer
                    Tag.BitString.value -> Tag.BitString
                    Tag.OctetString.value -> Tag.OctetString
                    Tag.Oid.value -> Tag.Oid
                    Tag.Enum.value -> Tag.Enum
                    Tag.Sequence.value -> Tag.Sequence
                    Tag.UTCTime.value -> Tag.UTCTime
                    Tag.GeneralizedTime.value -> Tag.GeneralizedTime
                    Tag.ContextSpecificConstructed0.value -> Tag.ContextSpecificConstructed0
                    Tag.ContextSpecificConstructed1.value -> Tag.ContextSpecificConstructed1
                    Tag.ContextSpecificConstructed3.value -> Tag.ContextSpecificConstructed3
                    else -> throw IllegalArgumentException("Invalid Tag discriminant: " + discriminant)
                }
            }, { it.value })
    }
}

public val CONSTRUCTED: UByte = 0x20u.toUByte()

public val CONTEXT_SPECIFIC: UByte = 0x80u.toUByte()

public fun Int.Companion.from(tag: Tag): Int = tag.toInt()

public fun UByte.Companion.from(tag: Tag): UByte = tag.toUByte()

public fun expectTagAndGetValueLimited(input: Reader, tag: Tag, sizeLimit: Int): Result<Input, Error> {
    val (actualTag, inner) = when (val tryResult = readTagAndGetValueLimited(input, sizeLimit)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Input, Error>(tryResult.errValue()) }
    if (Int.from(tag) != actualTag.toInt()) {
        return Result.Err<Input, Error>(Error.BadDer)
    }
    return Result.Ok<Input, Error>(inner)
}

public fun <R> nestedLimited(input: Reader, tag: Tag, error: Error, decoder: (Reader) -> Result<R, Error>, sizeLimit: Int): Result<R, Error> =
    run {
        val matchVal = expectTagAndGetValueLimited(input, tag, sizeLimit)
        when (matchVal) { is Result.Ok<*, *> -> {
            val value = matchVal.okValue()
            value.readAll(error, decoder)
        }; is Result.Err<*, *> -> {
            Result.Err<R, Error>(error)
        } }
    }

// Note: investigate taking decoder as a reference to reduce generated code
// size.
public fun <R> nested(input: Reader, tag: Tag, error: Error, decoder: (Reader) -> Result<R, Error>): Result<R, Error> = nestedLimited(input, tag, error, decoder, TWO_BYTE_DER_SIZE)

public fun expectTag(input: Reader, tag: Tag): Result<Input, Error> {
    val (actualTag, value) = when (val tryResult = readTagAndGetValueLimited(input, TWO_BYTE_DER_SIZE)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Input, Error>(tryResult.errValue()) }
    if (Int.from(tag) != actualTag.toInt()) {
        return Result.Err<Input, Error>(Error.BadDer)
    }
    return Result.Ok<Input, Error>(value)
}

public fun readTagAndGetValue(input: Reader): Result<Pair<UByte, Input>, Error> = readTagAndGetValueLimited(input, TWO_BYTE_DER_SIZE)

public fun readTagAndGetValueLimited(input: Reader, sizeLimit: Int): Result<Pair<UByte, Input>, Error> {
    val tag = when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) }
    if ((tag and HIGH_TAG_RANGE_START) == HIGH_TAG_RANGE_START) {
        return Result.Err<Pair<UByte, Input>, Error>(Error.BadDer)
        // High tag number form is not allowed.
    }
    // If the high order bit of the first byte is set to zero then the length
    // is encoded in the seven remaining bits of that byte. Otherwise, those
    // seven bits represent the number of bytes used to encode the length.
    val length =
        run {
            val matchVal = when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) }
            when {
                (matchVal and SHORT_FORM_LEN_MAX) == 0u.toUByte() -> {
                    val n = matchVal
                    Int.from(n)
                }
                matchVal == LONG_FORM_LEN_ONE_BYTE -> {
                    val lengthByte = when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) }
                    if (lengthByte < SHORT_FORM_LEN_MAX) {
                        return Result.Err<Pair<UByte, Input>, Error>(Error.BadDer)
                        // Not the canonical encoding.
                    }
                    Int.from(lengthByte)
                }
                matchVal == LONG_FORM_LEN_TWO_BYTES -> {
                    val lengthByteOne = Int.from(when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) })
                    val lengthByteTwo = Int.from(when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) })
                    val combined = (lengthByteOne shl 8) or lengthByteTwo
                    if (combined <= LONG_FORM_LEN_ONE_BYTE_MAX) {
                        return Result.Err<Pair<UByte, Input>, Error>(Error.BadDer)
                        // Not the canonical encoding.
                    }
                    combined
                }
                matchVal == LONG_FORM_LEN_THREE_BYTES -> {
                    val lengthByteOne1 = Int.from(when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) })
                    val lengthByteTwo1 = Int.from(when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) })
                    val lengthByteThree = Int.from(when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) })
                    val combined1 = (lengthByteOne1 shl 16) or (lengthByteTwo1 shl 8) or lengthByteThree
                    if (combined1 <= LONG_FORM_LEN_TWO_BYTES_MAX) {
                        return Result.Err<Pair<UByte, Input>, Error>(Error.BadDer)
                        // Not the canonical encoding.
                    }
                    combined1
                }
                matchVal == LONG_FORM_LEN_FOUR_BYTES -> {
                    val lengthByteOne2 = Int.from(when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) })
                    val lengthByteTwo2 = Int.from(when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) })
                    val lengthByteThree1 = Int.from(when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) })
                    val lengthByteFour = Int.from(when (val tryResult = input.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) })
                    val combined2 = (lengthByteOne2 shl 24) or (lengthByteTwo2 shl 16) or (lengthByteThree1 shl 8) or lengthByteFour
                    if (combined2 <= LONG_FORM_LEN_THREE_BYTES_MAX) {
                        return Result.Err<Pair<UByte, Input>, Error>(Error.BadDer)
                        // Not the canonical encoding.
                    }
                    combined2
                }
                else -> {
                    return Result.Err<Pair<UByte, Input>, Error>(Error.BadDer)
                    // We don't support longer lengths.
                }
            }
        }
    if (length >= sizeLimit) {
        return Result.Err<Pair<UByte, Input>, Error>(Error.BadDer)
        // The length is larger than the caller accepts.
    }
    val inner = when (val tryResult = input.readBytes(length).mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<UByte, Input>, Error>(tryResult.errValue()) }
    return Result.Ok<Pair<UByte, Input>, Error>(Pair(tag, inner))
}

/**
 * Prepend `bytes` with the given ASN.1 [Tag] and appropriately encoded length byte(s).
 * Useful for "adding back" ASN.1 bytes to parsed content.
 */
public fun asn1Wrap(tag: Tag, bytes: List<UByte>): Vec<UByte, Global> {
    val len = bytes.size
    // The length is encoded differently depending on how many bytes there are
    return if (len < SHORT_FORM_LEN_MAX.toInt()) {
        // Short form: the length is encoded using a single byte
        // Contents: Tag byte, single length byte, and passed bytes
        val ret = Vec.withCapacity<UByte>(2 + len, PrimitiveLayouts.U8)
        ret.push(tag.into())
        // Tag byte
        ret.push(len.toUByte())
        // Single length byte
        ret.extendFromSlice(bytes)
        // Passed bytes
        ret
    } else {
        // Long form: The length is encoded using multiple bytes
        // Contents: Tag byte, number-of-length-bytes byte, length bytes, and passed bytes
        // The first byte indicates how many more bytes will be used to encode the length
        // First, get a big-endian representation of the byte slice's length
        val size = run { val rawBits = len.toUInt(); ubyteArrayOf((rawBits shr 24).toUByte(), (rawBits shr 16).toUByte(), (rawBits shr 8).toUByte(), rawBits.toUByte()) }
        // Find the number of leading empty bytes in that representation
        // This will determine the smallest number of bytes we need to encode the length
        val leadingZeroBytes = run { val optRecv0 = size.indexOfFirst({ byte -> byte != 0u.toUByte() }).takeIf { it >= 0 }; val optDefault0 = size.size; optRecv0 ?: optDefault0 }
        check(leadingZeroBytes < size.size)
        // Number of bytes used - number of not needed bytes = smallest number needed
        val encodedBytes = size.size - leadingZeroBytes
        val ret1 = Vec.withCapacity<UByte>(2 + encodedBytes + len, PrimitiveLayouts.U8)
        // Indicate this is a number-of-length-bytes byte by setting the high order bit
        val numberOfLengthBytesByte = (SHORT_FORM_LEN_MAX + encodedBytes.toUByte()).toUByte()
        ret1.push(tag.into())
        // Tag byte
        ret1.push(numberOfLengthBytesByte)
        // Number-of-length-bytes byte
        ret1.extendFromSlice(((size).sliceArray(leadingZeroBytes until size.size)))
        // Length bytes
        ret1.extendFromSlice(bytes)
        // Passed bytes
        ret1
    }
}

// Maximum size that can be expressed in a two byte long form len.
public val LONG_FORM_LEN_TWO_BYTES_MAX: Int = 0xffff

// Long-form DER encoded lengths of two bytes can express lengths up to the following limit.
//
// The upstream ring.io.der.readTagAndGetValue() function limits itself to up to two byte
// long-form DER lengths, and so this limit represents the maximum length that was possible to
// read before the introduction of the readTagAndGetValueLimited function.
public val TWO_BYTE_DER_SIZE: Int = LONG_FORM_LEN_TWO_BYTES_MAX

// Maximum size that can be expressed in a four byte long form der len.
public val LONG_FORM_LEN_FOUR_BYTES_MAX: Int = 0xffffffff.toInt()

// The maximum size of a DER value that Webpki can support reading.
//
// Webpki limits itself to four byte long-form DER lengths, and so this limit represents
// the maximum size tagged DER value that can be read for any purpose.
public val MAX_DER_SIZE: Int = LONG_FORM_LEN_FOUR_BYTES_MAX

// DER Tag identifiers have two forms:
// * Low tag number form (for tags values in the range [0..30]
// * High tag number form (for tag values in the range [31..]
// We only support low tag number form.
public val HIGH_TAG_RANGE_START: UByte = 31u.toUByte()

// DER length octets have two forms:
// * Short form: 1 octet supporting lengths between 0 and 127.
// * Long definite form: 2 to 127 octets, number of octets encoded into first octet.
public val SHORT_FORM_LEN_MAX: UByte = 128u.toUByte()

// Leading octet for long definite form DER length expressed in second byte.
public val LONG_FORM_LEN_ONE_BYTE: UByte = 0x81u.toUByte()

// Maximum size that can be expressed in a one byte long form len.
public val LONG_FORM_LEN_ONE_BYTE_MAX: Int = 0xff

// Leading octet for long definite form DER length expressed in subsequent two bytes.
public val LONG_FORM_LEN_TWO_BYTES: UByte = 0x82u.toUByte()

// Leading octet for long definite form DER length expressed in subsequent three bytes.
public val LONG_FORM_LEN_THREE_BYTES: UByte = 0x83u.toUByte()

// Maximum size that can be expressed in a three byte long form len.
public val LONG_FORM_LEN_THREE_BYTES_MAX: Int = 0xffffff

// Leading octet for long definite form DER length expressed in subsequent four bytes.
public val LONG_FORM_LEN_FOUR_BYTES: UByte = 0x84u.toUByte()

// Note: investigate taking decoder as a reference to reduce generated code
// size.
public fun nestedOfMut(input: Reader, outerTag: Tag, innerTag: Tag, error: Error, allowEmpty: Boolean, decoder: (Reader) -> Result<Unit, Error>): Result<Unit, Error> {
    return nested(input, outerTag, error.clone(), closure1@{ outer ->
        if (allowEmpty && outer.atEnd()) {
            return@closure1 Result.Ok<Unit, Error>(Unit)
        }
        while (true) {
            when (val tryResult = nested(outer, innerTag, error.clone(), { inner -> decoder(inner) })) {
                is Result.Ok<*, *> -> tryResult.okValue()
                is Result.Err<*, *> -> return@closure1 Result.Err<Unit, Error>(tryResult.errValue())
            }
            if (outer.atEnd()) {
                break
            }
        }
        Result.Ok<Unit, Error>(Unit)
    })
}

public fun bitStringWithNoUnusedBits(input: Reader): Result<Input, Error> {
    return nested(input, Tag.BitString, Error.TrailingData(DerTypeId.BitString), closure2@{ value ->
        val unusedBitsAtEnd = when (val tryResult = value.readByte().mapErr({ Error.BadDer })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure2 Result.Err<Input, Error>(tryResult.errValue()) }
        if (unusedBitsAtEnd != 0) {
            return@closure2 Result.Err<Input, Error>(Error.BadDer)
        }
        Result.Ok<Input, Error>(value.readBytesToEnd())
    })
}

public open class BitStringFlags(
    public var rawBits: List<UByte>,
) {
    public open fun bitSet(bit: Int): Boolean {
        val byteIndex = bit / 8
        val bitShift = 7 - (bit % 8)
        return if (this.rawBits.size < (byteIndex + 1)) {
            false
        } else {
            (((this.rawBits[byteIndex].toUInt() shr bitShift).toUByte()) and 1u.toUByte()) != 0u.toUByte()
        }
    }

    public companion object
}

// ASN.1 BIT STRING fields for sets of flags are encoded in DER with some peculiar details related
// to padding. Notably this means we expect an indicator of the number of bits of padding, and then
// the actual bit values. See this Stack Overflow discussion[0], and ITU X690-0207[1] Section 8.6
// and Section 11.2 for more information.
//
// [0]: https://security.stackexchange.com/a/10396
// [1]: https://www.itu.int/ITU-T/studygroups/com17/languages/X.690-0207.pdf
public fun bitStringFlags(input: Input): Result<BitStringFlags, Error> {
    return input.readAll(Error.BadDer, closure3@{ bitString ->
        // ITU X690-0207 11.2:
        // "The initial octet shall encode, as an unsigned binary integer with bit 1 as the least
        // significant bit, the number of unused bits in the final subsequent octet.
        // The number shall be in the range zero to seven"
        val paddingBits = when (val tryResult = bitString.readByte().mapErr({ Error.BadDer })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure3 Result.Err(tryResult.errValue()) }
        val rawBits = bitString.readBytesToEnd().asSliceLessSafe()
        run {
            val matchVal = Pair(paddingBits, rawBits.last())
            when {
                // It's illegal to have more than 7 bits of padding.
                matchVal.first >= 8 -> Result.Err(Error.BadDer)
                // If the raw bitflags are empty there should be no padding.
                matchVal.first == 0 && matchVal.second == null -> Result.Ok<BitStringFlags, Error>(BitStringFlags(rawBits = rawBits))
                matchVal.second == null -> Result.Err(Error.BadDer)
                // If there are padding bits then the last bit of the last raw byte must be 0 or the
                // distinguished encoding rules are not being followed.
                matchVal.first in 1..7 && matchVal.second != null && matchVal.second and ((1 shl paddingBits.toInt()) - 1) != 0 -> Result.Err(Error.BadDer)
                else -> Result.Ok<BitStringFlags, Error>(BitStringFlags(rawBits = rawBits))
            }
        }
    })
}

public fun fromDerUByte(reader: Reader): Result<UByte, Error> {
    return run {
        val matchVal = when (val tryResult = nonnegativeInteger(reader)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<UByte, Error>(tryResult.errValue()) }.asSliceLessSafe()
        when {
            matchVal.size == 1 -> {
                val b = matchVal[0]
                Result.Ok<UByte, Error>(b)
            }
            else -> Result.Err<UByte, Error>(Error.BadDer)
        }
    }
}

public val UByte.Companion.TYPE_ID: DerTypeId get() = DerTypeId.U8

public fun nonnegativeInteger(input: Reader): Result<Input, Error> {
    val value = when (val tryResult = expectTag(input, Tag.Integer)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Input, Error>(tryResult.errValue()) }
    return run {
        val matchVal = when (val tryResult = value.asSliceLessSafe().splitFirst().okOr(Error.BadDer)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Input, Error>(tryResult.errValue()) }
        when {
            // Zero or leading zero.
            matchVal.first == 0 -> {
                val rest = matchVal.second
                run {
                    val matchVal1 = rest.first()
                    when {
                        // Zero
                        matchVal1 == null -> Result.Ok<Input, Error>(value)
                        // Necessary leading zero.
                        matchVal1 != null && matchVal1 and 0x80 == 0x80 -> Result.Ok<Input, Error>(Input.from(rest))
                        // Unnecessary leading zero.
                        else -> Result.Err<Input, Error>(Error.BadDer)
                    }
                }
            }
            // Positive value with no leading zero.
            matchVal.first and 0x80 == 0x00 -> Result.Ok<Input, Error>(value)
            // Negative value.
            else -> Result.Err<Input, Error>(Error.BadDer)
        }
    }
}

public fun endOfInputErr(arg0: EndOfInput): Error = Error.BadDer

// Like mozilla.pkix, we accept the nonconformant explicit encoding of
// the default value (false) for compatibility with real-world certificates.
public fun fromDerBoolean(reader: Reader): Result<Boolean, Error> {
    if (!reader.peek(Tag.Boolean.into())) {
        return Result.Ok<Boolean, Error>(false)
    }
    return nested(reader, Tag.Boolean, Error.TrailingData(Boolean.TYPE_ID), { input -> run {
        val matchVal = input.readByte()
        when {
            matchVal is Result.Ok && matchVal.okValue() == 0xff -> Result.Ok<Boolean, Error>(true)
            matchVal is Result.Ok && matchVal.okValue() == 0x00 -> Result.Ok<Boolean, Error>(false)
            else -> Result.Err<Boolean, Error>(Error.BadDer)
        }
    } })
}

public val Boolean.Companion.TYPE_ID: DerTypeId get() = DerTypeId.Bool
