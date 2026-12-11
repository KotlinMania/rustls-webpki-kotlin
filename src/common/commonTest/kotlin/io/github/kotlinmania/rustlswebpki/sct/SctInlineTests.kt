// port-lint: tests sct.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustlswebpki.sct

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.alloc.vec.new
import io.github.kotlinmania.rustlang.alloc.vec.withCapacity
import io.github.kotlinmania.rustlang.core.convert.num.tryFrom
import io.github.kotlinmania.rustlang.core.marker.PhantomData
import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.untrusted.Input

public open class TestSct internal constructor(
    public var version: UByte,
    public var logId: UByteArray,
    public var timestampMs: ULong,
    extensionsCtorArg: Vec<UByte, Global>,
    public var signatureAlgorithm: UByteArray,
    signatureCtorArg: Vec<UByte, Global>,
) {
    public var extensions: Vec<UByte, Global> = extensionsCtorArg
        internal set

    public var signature: Vec<UByte, Global> = signatureCtorArg
        internal set

    public open fun encode(): Vec<UByte, Global> {
        val encoded = Vec.from(listOf(this.version), PrimitiveLayouts.U8)
        encoded.extendFromSlice(this.logId)
        encoded.extendFromSlice(run { val rawBits = this.timestampMs; ubyteArrayOf((rawBits shr 56).toUByte(), (rawBits shr 48).toUByte(), (rawBits shr 40).toUByte(), (rawBits shr 32).toUByte(), (rawBits shr 24).toUByte(), (rawBits shr 16).toUByte(), (rawBits shr 8).toUByte(), rawBits.toUByte()) })
        encoded.extend(u16LengthPrefixed(this.extensions))
        encoded.extendFromSlice(this.signatureAlgorithm)
        encoded.extend(u16LengthPrefixed(this.signature))
        return encoded
    }

    public companion object {
        public operator fun invoke(
            version: UByte,
            logId: UByteArray,
            timestampMs: ULong,
            extensions: Vec<UByte, Global>,
            signatureAlgorithm: UByteArray,
            signature: Vec<UByte, Global>,
        ): TestSct = TestSct(
            version = version,
            logId = logId,
            timestampMs = timestampMs,
            extensionsCtorArg = extensions,
            signatureAlgorithm = signatureAlgorithm,
            signatureCtorArg = signature,
        )

        public fun default(): TestSct =
            TestSct(version = 0u.toUByte(), logId = UByteArray(32) { 108u.toUByte() }, timestampMs = run {
                val bytesTmp5 = UByteArray(8) { 116u.toUByte() }
                ((bytesTmp5[0].toULong() shl 56) or (bytesTmp5[1].toULong() shl 48) or (bytesTmp5[2].toULong() shl 40) or (bytesTmp5[3].toULong() shl 32) or (bytesTmp5[4].toULong() shl 24) or (bytesTmp5[5].toULong() shl 16) or (bytesTmp5[6].toULong() shl 8) or bytesTmp5[7].toULong())
            }, extensions = Vec.new<UByte>(PrimitiveLayouts.U8), signatureAlgorithm = "sa".encodeToByteArray().toUByteArray(), signature = Vec.from(listOf(115u.toUByte()), PrimitiveLayouts.U8))
    }
}

internal fun encodeSctList(scts: Iterable<Vec<UByte, Global>>): Vec<UByte, Global> {
    val encoded = Vec.new<UByte>(PrimitiveLayouts.U8)
    for (sct in scts) {
        encoded.extend(u16LengthPrefixed(sct))
    }
    return u16LengthPrefixed(encoded)
}

internal fun u16LengthPrefixed(body: Vec<UByte, Global>): Vec<UByte, Global> {
    val length = UShort.tryFrom(body.len()).unwrap()
    val encoded = Vec.withCapacity<UByte>(2 + body.len(), PrimitiveLayouts.U8)
    encoded.extendFromSlice(run { val rawBits = length.toUInt(); ubyteArrayOf((rawBits shr 8).toUByte(), rawBits.toUByte()) })
    encoded.extend(body)
    return encoded
}

public class SctInlineTests {
    @kotlin.test.Test
    public fun absentSctSequence() {
        check(SctParser
            .new(null)
            .unwrap()
            .next() == null)
    }

    @kotlin.test.Test
    public fun emptySctSequence() {
        check((Error.MalformedSct).rustEquals(SctParser.new(Input.from(listOf())).err()))
    }

    @kotlin.test.Test
    public fun truncatedSctLengthInSequence() {
        check((Error.MalformedSct).rustEquals(SctParser.new(Input.from(listOf(0))).err()))
    }

    @kotlin.test.Test
    public fun emptySctInSequence() {
        check((Error.MalformedSct).rustEquals(SctParser.new(Input.from(listOf(0, 0))).err()))
    }

    @kotlin.test.Test
    public fun truncatedSctInSequence() {
        check((Error.MalformedSct).rustEquals(SctParser.new(Input.from(listOf(0, 1))).err()))
    }

    @kotlin.test.Test
    public fun sampleSct() {
        val bytes = encodeSctList(listOf(TestSct.default().encode()))
        SignedCertificateTimestamp.tryFrom(((bytes).asSlice().subList(4, (bytes).len()))).unwrap()
        check(SignedCertificateTimestamp(logId = UByteArray(32) { 108u.toUByte() }, timestampMs = 0x7474747474747474uL, futureLifetimeForSignature = PhantomData()) == (SctParser
            .new(Input.from(bytes))
            .unwrap()
            .next())!!
            .unwrap())
    }

    @kotlin.test.Test
    public fun terminateIteratorAfterErrorWithinSct() {
        val bytes = encodeSctList(listOf(Unit.let { structBase0 -> TestSct(version = structBase0.version, logId = structBase0.logId, timestampMs = structBase0.timestampMs, extensions = structBase0.extensions, signatureAlgorithm = structBase0.signatureAlgorithm, signature = Vec.new<UByte>(PrimitiveLayouts.U8)) }.encode()))
        SignedCertificateTimestamp.tryFrom(((bytes).asSlice().subList(4, (bytes).len()))).unwrapErr()
        val iter = SctParser.new(Input.from(bytes)).unwrap()
        check(iter.next() == Result.Err(Error.MalformedSct))
        check(iter.next() == null)
    }

    @kotlin.test.Test
    public fun continueIteratorAfterUnsupportedVersion() {
        val bytes =
            encodeSctList(listOf(TestSct.default().encode(), Vec.from(listOf(0x1, 0x7, 0x0, 0x0, 0x1, 63u.toUByte())), Unit
                .let { structBase2 -> TestSct(version = structBase2.version, logId = UByteArray(32) { 109u.toUByte() }, timestampMs = run {
                    val bytesTmp1 = UByteArray(8) { 117u.toUByte() }
                    ((bytesTmp1[0].toULong() shl 56) or (bytesTmp1[1].toULong() shl 48) or (bytesTmp1[2].toULong() shl 40) or (bytesTmp1[3].toULong() shl 32) or (bytesTmp1[4].toULong() shl 24) or (bytesTmp1[5].toULong() shl 16) or (bytesTmp1[6].toULong() shl 8) or bytesTmp1[7].toULong())
                }, extensions = structBase2.extensions, signatureAlgorithm = structBase2.signatureAlgorithm, signature = structBase2.signature) }
                .encode()))
        val iter = SctParser.new(Input.from(bytes)).unwrap()
        check((iter
            .next())!!
            .unwrap()
            .logIdAndTimestamp() == LogIdAndTimestamp(logId = UByteArray(32) { 108u.toUByte() }, timestampMs = 0x7474747474747474uL))
        check(iter.next() == Result.Err(Error.UnsupportedSctVersion))
        check((iter
            .next())!!
            .unwrap()
            .logIdAndTimestamp() == LogIdAndTimestamp(logId = UByteArray(32) { 109u.toUByte() }, timestampMs = 0x7575757575757575uL))
        check(iter.next() == null)
    }

    @kotlin.test.Test
    public fun illegalEmptySignature() {
        val bytes = Unit.let { structBase3 -> TestSct(version = structBase3.version, logId = structBase3.logId, timestampMs = structBase3.timestampMs, extensions = structBase3.extensions, signatureAlgorithm = structBase3.signatureAlgorithm, signature = Vec.new<UByte>(PrimitiveLayouts.U8)) }.encode()
        check((Error.MalformedSct).rustEquals(SignedCertificateTimestamp.tryFrom((bytes).asSlice()).err()))
    }

    @kotlin.test.Test
    public fun illegalUnknownVersion() {
        val bytes = Unit.let { structBase4 -> TestSct(version = 1u.toUByte(), logId = structBase4.logId, timestampMs = structBase4.timestampMs, extensions = structBase4.extensions, signatureAlgorithm = structBase4.signatureAlgorithm, signature = structBase4.signature) }.encode()
        check((Error.UnsupportedSctVersion).rustEquals(SignedCertificateTimestamp.tryFrom((bytes).asSlice()).err()))
    }

    @kotlin.test.Test
    public fun illegalTrailingExtensionData() {
        val bytes = ubyteArrayOf(0x0u.toUByte(), 0x1u.toUByte(), 63u.toUByte(), 120u.toUByte())
        check((Error.MalformedSct).rustEquals(SctParser.new(Input.from(bytes)).err()))
    }
}
