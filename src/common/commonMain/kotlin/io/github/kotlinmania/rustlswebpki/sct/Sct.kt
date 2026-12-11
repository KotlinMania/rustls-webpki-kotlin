// port-lint: source sct.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustlswebpki.sct

import io.github.kotlinmania.rustlang.core.marker.PhantomData
import io.github.kotlinmania.rustlang.core.mem.FieldSpec
import io.github.kotlinmania.rustlang.core.mem.PrimitiveArrayLayouts
import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.mem.ReprKind
import io.github.kotlinmania.rustlang.core.mem.StructLayout
import io.github.kotlinmania.rustlang.core.mem.StructTypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

public fun interface FnCallback {
    public operator fun invoke(arg0: UByteArray): Result<Int, Error>
}

public open class SctParser(
    public var reader: Reader,
    public var done: Boolean,
) : Iterable<Result<SignedCertificateTimestamp, Error>> {
    override fun iterator(): Iterator<Result<SignedCertificateTimestamp, Error>> =
        object : AbstractIterator<Result<SignedCertificateTimestamp, Error>>() {
            override fun computeNext() {
                when (val v = this@SctParser.next()) {
                    null -> done()
                    else -> setNext(v)
                }
            }
        }

    public open fun sizeHint(): Pair<Int, Int?> = Pair(0, null)

    public open fun next(): Result<SignedCertificateTimestamp, Error>? {
        if (this.done || this.reader.atEnd()) {
            return null
        }
        val result = readField(this.reader, ::nonZeroU16Len).andThen({ item -> SignedCertificateTimestamp.tryFrom(item.asSliceLessSafe()) })
        when {
            result is Result.Err && result.errValue() == Error.UnsupportedSctVersion -> {}
            result is Result.Ok -> {}
            result is Result.Err -> this.done = true
            else -> error("unreachable")
        }
        return result
    }

    public companion object {
        public fun new(input: Input?): Result<SctParser, Error> {
            return Result.Ok<SctParser, Error>(SctParser(reader = when (input) {
                null -> Reader.new(Input.from(listOf()))
                else -> {
                    val input1 = input
                    Reader.new(when (val tryResult = input1.readAll(Error.MalformedSct, { rd -> readField(rd, ::nonZeroU16Len) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SctParser, Error>(tryResult.errValue()) })
                }
            }, done = false))
        }
    }
}

/**
 * This is `SignedCertificateTimestamp` defined in [RFC6962][].
 *
 * [RFC6962]: https://www.rfc-editor.org/rfc/rfc6962.html#section-3.2
 */
public open class SignedCertificateTimestamp internal constructor(
    public var logId: UByteArray,
    public var timestampMs: ULong,
    futureLifetimeForSignatureCtorArg: PhantomData<Unit>,
) {
    public var futureLifetimeForSignature: PhantomData<Unit> = futureLifetimeForSignatureCtorArg
        internal set

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SignedCertificateTimestamp) return false
        if (!this.logId.contentEquals(other.logId)) return false
        if (this.timestampMs != other.timestampMs) return false
        if (this.futureLifetimeForSignature != other.futureLifetimeForSignature) return false
        return true
    }

    override fun hashCode(): Int {
        var result = this.logId.contentHashCode()
        result = 31 * result + this.timestampMs.hashCode()
        result = 31 * result + this.futureLifetimeForSignature.hashCode()
        return result
    }

    override fun toString(): String = "SignedCertificateTimestamp(logId=$logId, timestampMs=$timestampMs, futureLifetimeForSignature=$futureLifetimeForSignature)"

    public open fun logIdAndTimestamp(): LogIdAndTimestamp = LogIdAndTimestamp(logId = this.logId, timestampMs = this.timestampMs)

    public companion object {
        public operator fun invoke(
            logId: UByteArray,
            timestampMs: ULong,
            futureLifetimeForSignature: PhantomData<Unit>,
        ): SignedCertificateTimestamp = SignedCertificateTimestamp(
            logId = logId,
            timestampMs = timestampMs,
            futureLifetimeForSignatureCtorArg = futureLifetimeForSignature,
        )

        public fun tryFrom(bytes: List<UByte>): Result<SignedCertificateTimestamp, Error> {
            val input = Input.from(bytes)
            return input.readAll(Error.MalformedSct, closure@{ rd ->
                run {
                    val matchVal = when (val tryResult = readArray(rd)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
                    when {
                        matchVal.size == 1 && matchVal[0] == 0u.toUByte() -> {}
                        else -> {
                            return@closure Result.Err(Error.UnsupportedSctVersion)
                        }
                    }
                }
                val logId = when (val tryResult = readArray(rd)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
                val timestampMs =
                    run {
                        val bytesTmp1 = when (val tryResult = readArray(rd)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
                        ((bytesTmp1[0].toULong() shl 56) or (bytesTmp1[1].toULong() shl 48) or (bytesTmp1[2].toULong() shl 40) or (bytesTmp1[3].toULong() shl 32) or (bytesTmp1[4].toULong() shl 24) or (bytesTmp1[5].toULong() shl 16) or (bytesTmp1[6].toULong() shl 8) or bytesTmp1[7].toULong())
                    }
                when (val tryResult = readField(rd, ::anyU16Len)) {
                    is Result.Ok<*, *> -> tryResult.okValue()
                    is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue())
                }
                run {
                    val bytesTmp2 = when (val tryResult = readArray(rd)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
                    ((bytesTmp2[0].toInt() shl 8) or bytesTmp2[1].toInt()).toUShort()
                }
                when (val tryResult = readField(rd, ::nonZeroU16Len)) {
                    is Result.Ok<*, *> -> tryResult.okValue()
                    is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue())
                }
                Result.Ok<SignedCertificateTimestamp, Error>(SignedCertificateTimestamp(logId = logId, timestampMs = timestampMs, futureLifetimeForSignature = PhantomData()))
            })
        }
    }
}

/**
 * The certificate transparency log ID and associated inclusion timestamp.
 */
public open class LogIdAndTimestamp(
    /**
     * Log ID
     */
    public var logId: UByteArray,
    /**
     * Inclusion timestamp in milliseconds.
     */
    public var timestampMs: ULong,
) {
    public open fun clone(): LogIdAndTimestamp = LogIdAndTimestamp(logId, timestampMs)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is LogIdAndTimestamp) return false
        if (!this.logId.contentEquals(other.logId)) return false
        if (this.timestampMs != other.timestampMs) return false
        return true
    }

    override fun hashCode(): Int {
        var result = this.logId.contentHashCode()
        result = 31 * result + this.timestampMs.hashCode()
        return result
    }

    override fun toString(): String = "LogIdAndTimestamp(logId=$logId, timestampMs=$timestampMs)"

    public companion object {
        public val TYPE_LAYOUT: StructTypeLayout<LogIdAndTimestamp> =
            StructTypeLayout(
                StructLayout.compute(
                    name = "LogIdAndTimestamp",
                    fields = listOf(
                        FieldSpec("logId", 32L, 1L),
                        FieldSpec("timestampMs", 8L, 8L),
                    ),
                    repr = ReprKind.RUST,
                ),
                { addr ->
                    LogIdAndTimestamp(
                        (PrimitiveArrayLayouts.uByteArray(32)).readNative(addr),
                        (PrimitiveLayouts.U64).readNative(addr + 32L),
                    )
                },
                { addr, value ->
                    (PrimitiveArrayLayouts.uByteArray(32)).writeNative(addr, value.logId)
                    (PrimitiveLayouts.U64).writeNative(addr + 32L, value.timestampMs)
                },
            )

        public fun typeLayout(): StructTypeLayout<LogIdAndTimestamp> = TYPE_LAYOUT
    }
}

/**
 * Read a length-prefixed field from `rd`.
 *
 * The length is encoded in `N` bytes and those bytes are decoded by `intoSize`.
 */
internal fun readField(rd: Reader, intoSize: FnCallback, n: Int = 0): Result<Input, Error> {
    val len = when (val tryResult = intoSize(when (val tryResult = readArray(rd, n)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Input, Error>(tryResult.errValue()) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Input, Error>(tryResult.errValue()) }
    return rd.readBytes(len).mapErr({ Error.MalformedSct })
}

/**
 * Read `N` bytes from `rd` as an array.
 */
internal fun readArray(rd: Reader, n: Int = 0): Result<UByteArray, Error> {
    return when (val tryResult = rd.readBytes(n).mapErr({ Error.MalformedSct })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<UByteArray, Error>(tryResult.errValue()) }.asSliceLessSafe().tryInto().mapErr({ Error.MalformedSct })
}

/**
 * Converts two bytes into a Int.
 *
 * Does not fail.
 */
internal fun anyU16Len(bytes: UByteArray): Result<Int, Error> =
    Result.Ok<Int, Error>(run {
        val bytesTmp3 = bytes
        ((bytesTmp3[0].toInt() shl 8) or bytesTmp3[1].toInt()).toUShort()
    }.toInt())

/**
 * Converts two bytes into a Int, erroring if the result is zero.
 */
internal fun nonZeroU16Len(bytes: UByteArray): Result<Int, Error> {
    return when (val matchVal = when (val tryResult = anyU16Len(bytes)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Int, Error>(tryResult.errValue()) }) {
        0 -> Result.Err<Int, Error>(Error.MalformedSct)
        else -> {
            val len = matchVal
            Result.Ok<Int, Error>(len)
        }
    }
}

/**
 * Possible errors from SCT parsing and processing
 */
public sealed class Error : io.github.kotlinmania.rustlang.core.error.Error {
    /**
     * The SCT was somehow misencoded, truncated or otherwise corrupt.
     */
    public data object MalformedSct : Error()

    /**
     * An unsupported SCT version was encountered.
     *
     * This library only supports `v1(0)`.
     */
    public data object UnsupportedSctVersion : Error()

    public fun rustEquals(other: Error): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
            MalformedSct -> 0
            UnsupportedSctVersion -> 1
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()

    public open fun fmt(f: StringBuilder): Result<Unit, io.github.kotlinmania.rustlang.core.fmt.Error> =
        when (this) {
            Error.MalformedSct -> run {
                f.append("malformed SCT")
                Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
            }
            Error.UnsupportedSctVersion -> run {
                f.append("unsupported SCT version")
                Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
            }
        }

    final override fun toString(): String = StringBuilder().also { this.fmt(it) }.toString()
}
