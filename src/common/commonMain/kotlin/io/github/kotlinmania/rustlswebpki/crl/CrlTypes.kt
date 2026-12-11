package io.github.kotlinmania.rustlswebpki.crl

import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.mem.TransparentTypeLayout
import io.github.kotlinmania.rustlang.core.mem.TypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlswebpki.der.Tag
import io.github.kotlinmania.rustlswebpki.der.bitStringFlags
import io.github.kotlinmania.rustlswebpki.der.expectTag
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

// https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
public sealed class KeyUsageMode(
    public val value: UByte,
) {
    // DigitalSignature = 0,
    // ContentCommitment = 1,
    // KeyEncipherment = 2,
    // DataEncipherment = 3,
    // KeyAgreement = 4,
    // CertSign = 5,
    public data object CrlSign : KeyUsageMode(6u.toUByte())

    public fun toByte(): Byte = value.toByte()

    public fun toUByte(): UByte = value

    public fun toShort(): Short = value.toShort()

    public fun toUShort(): UShort = value.toUShort()

    public fun toInt(): Int = value.toInt()

    public fun toUInt(): UInt = value.toUInt()

    public fun toLong(): Long = value.toLong()

    public fun toULong(): ULong = value.toULong()

    // https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.3
    public open fun check(input: Input?): Result<Unit, Error> {
        val bitString =
            when (input) {
                // While RFC 5280 requires KeyUsage be present, historically the absence of a KeyUsage
                // has been treated as "Any Usage". We follow that convention here and assume the absence
                // of KeyUsage implies the requiredKuBitIfPresent we're checking for.
                null -> {
                    return Result.Ok<Unit, Error>(Unit)
                }
                else -> {
                    val input1 = input
                    when (val tryResult = expectTag(Reader.new(input1), Tag.BitString)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
                }
            }
        val flags = when (val tryResult = bitStringFlags(bitString)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        return when (flags.bitSet(this.toInt())) {
            true -> Result.Ok<Unit, Error>(Unit)
            false -> Result.Err<Unit, Error>(Error.IssuerNotCrlSigner)
        }
    }

    public companion object {
        public fun typeLayout(): TypeLayout<KeyUsageMode> =
            TransparentTypeLayout<KeyUsageMode, UByte>(PrimitiveLayouts.U8, { discriminant ->
                when (discriminant) {
                    KeyUsageMode.CrlSign.value -> KeyUsageMode.CrlSign
                    else -> throw IllegalArgumentException("Invalid KeyUsageMode discriminant: " + discriminant)
                }
            }, { it.value })
    }
}

/**
 * Describes how much of a certificate chain is checked for revocation status.
 */
public sealed class RevocationCheckDepth {
    /**
     * Only check the end entity (leaf) certificate's revocation status.
     */
    public data object EndEntity : RevocationCheckDepth()

    /**
     * Check the revocation status of the end entity (leaf) and all intermediates.
     */
    public data object Chain : RevocationCheckDepth()

    public fun rustEquals(other: RevocationCheckDepth): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
            EndEntity -> 0
            Chain -> 1
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

/**
 * Describes how to handle the case where a certificate's revocation status is unknown.
 */
public sealed class UnknownStatusPolicy {
    /**
     * Treat unknown revocation status permissively, acting as if the certificate were
     * not revoked.
     */
    public data object Allow : UnknownStatusPolicy()

    /**
     * Treat unknown revocation status as an error condition, yielding
     * [Error.UnknownRevocationStatus].
     */
    public data object Deny : UnknownStatusPolicy()

    public fun rustEquals(other: UnknownStatusPolicy): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
            Allow -> 0
            Deny -> 1
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

/**
 * Describes how to handle the nextUpdate field of the CRL (i.e. expiration).
 */
public sealed class ExpirationPolicy {
    /**
     * Enforce the verification time is before the time in the nextUpdate field.
     * Treats an expired CRL as an error condition yielding [Error.CrlExpired].
     */
    public data object Enforce : ExpirationPolicy()

    /**
     * Ignore the CRL nextUpdate field.
     */
    public data object Ignore : ExpirationPolicy()

    public fun rustEquals(other: ExpirationPolicy): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
            Enforce -> 0
            Ignore -> 1
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}
