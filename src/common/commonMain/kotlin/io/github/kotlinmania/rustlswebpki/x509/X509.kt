// port-lint: source x509.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.rustlswebpki.x509

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlswebpki.der.CONSTRUCTED
import io.github.kotlinmania.rustlswebpki.der.CONTEXT_SPECIFIC
import io.github.kotlinmania.rustlswebpki.der.DerIterator
import io.github.kotlinmania.rustlswebpki.der.FromDer
import io.github.kotlinmania.rustlswebpki.der.Tag
import io.github.kotlinmania.rustlswebpki.der.expectTag
import io.github.kotlinmania.rustlswebpki.der.readTagAndGetValue
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.subjectname.GeneralName
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

public open class Extension(
    public var critical: Boolean,
    public var id: Input,
    public var value: Input,
) : FromDer<Extension> {
    public open fun unsupported(policy: UnknownExtensionPolicy): Result<Unit, Error> =
        run {
            val matchVal = Pair(policy, this.critical)
            when {
                matchVal.first == UnknownExtensionPolicy.Strict && matchVal.second == true -> Result.Err<Unit, Error>(Error.UnsupportedCriticalExtension)
                else -> Result.Ok<Unit, Error>(Unit)
            }
        }

    public override fun fromDer(reader: Reader): Result<Extension, Error> = Companion.fromDer(reader)

    public override val TYPE_ID: DerTypeId
        get() = Companion.TYPE_ID

    public companion object {
        public fun fromDer(reader: Reader): Result<Extension, Error> {
            val id = when (val tryResult = expectTag(reader, Tag.Oid)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Extension, Error>(tryResult.errValue()) }
            val critical = when (val tryResult = Boolean.fromDer(reader)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Extension, Error>(tryResult.errValue()) }
            val value = when (val tryResult = expectTag(reader, Tag.OctetString)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Extension, Error>(tryResult.errValue()) }
            return Result.Ok<Extension, Error>(Extension(id = id, critical = critical, value = value))
        }

        public val TYPE_ID: DerTypeId = DerTypeId.Extension
    }
}

public fun <T> setExtensionOnce(destination: T?, parser: () -> Result<T, Error>): Result<Unit, Error> {
    var destination1 = destination
    return when (destination1) {
        null -> {
            destination1 = when (val tryResult = parser()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
            Result.Ok<Unit, Error>(Unit)
        }
        // The extension value has already been set, indicating that we encountered it
        // more than once in our serialized data. That's invalid!
        else -> Result.Err<Unit, Error>(Error.ExtensionValueInvalid)
    }
}

public fun rememberExtension(extension: Extension, extPolicy: UnknownExtensionPolicy, handler: (UByte) -> Result<Unit, Error>): Result<Unit, Error> {
    // ISO arc for standard certificate and CRL extensions.
    // https://www.rfc-editor.org/rfc/rfc5280#appendix-A.2
    val ID_CE: UByteArray = ubyteArrayOf(((40u.toUByte() * 2u.toUByte()) + 5u.toUByte()).toUByte(), 29u.toUByte())
    if (extension.id.len() != ID_CE.size + 1 || !extension.id.asSliceLessSafe().startsWith(ID_CE)) {
        return extension.unsupported(extPolicy)
    }
    // safety: we verify len is non-zero and has the correct prefix above.
    val lastOctet = extension.id.asSliceLessSafe().last()!!
    return handler(lastOctet)
}

public sealed class UnknownExtensionPolicy {
    public data object Strict : UnknownExtensionPolicy()
    public data object IgnoreCritical : UnknownExtensionPolicy()

    private fun kmDiscriminant(): Int =
        when (this) {
            Strict -> 0
            IgnoreCritical -> 1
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
 * A certificate revocation list (CRL) distribution point name, describing a source of
 * CRL information for a given certificate as described in RFC 5280 section 4.2.3.13[^1].
 *
 * [^1]: <https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.13>
 */
public sealed class DistributionPointName : FromDer<DistributionPointName> {
    /**
     * The distribution point name is a relative distinguished name, relative to the CRL issuer.
     */
    public data object NameRelativeToCrlIssuer : DistributionPointName()

    /**
     * The distribution point name is a sequence of [GeneralName] items.
     */
    public class FullName internal constructor(valueCtorArg: DerIterator<GeneralName>) : DistributionPointName() {
        public var value: DerIterator<GeneralName> = valueCtorArg
            internal set

        public operator fun component1(): DerIterator<GeneralName> = this.value

        public fun copy(value: DerIterator<GeneralName> = this.value): FullName = FullName(valueCtorArg = value)

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is FullName) return false
            if (this.value != other.value) return false
            return true
        }

        override fun hashCode(): Int = this.value.hashCode()

        public companion object {
            public operator fun invoke(
                value: DerIterator<GeneralName>,
            ): FullName = FullName(
                valueCtorArg = value,
            )
        }
    }

    public override fun fromDer(reader: Reader): Result<DistributionPointName, Error> = Companion.fromDer(reader)

    public override val TYPE_ID: DerTypeId
        get() = Companion.TYPE_ID

    public companion object {
        public fun fromDer(reader: Reader): Result<DistributionPointName, Error> {
            // RFC 5280 section §4.2.1.13:
            // When the distributionPoint field is present, it contains either a
            // SEQUENCE of general names or a single value, nameRelativeToCRLIssuer
            val FULL_NAME_TAG: UByte = CONTEXT_SPECIFIC or CONSTRUCTED
            val NAME_RELATIVE_TO_CRL_ISSUER_TAG: UByte = CONTEXT_SPECIFIC or CONSTRUCTED or 1u.toUByte()
            val (tag, value) = when (val tryResult = readTagAndGetValue(reader)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<DistributionPointName, Error>(tryResult.errValue()) }
            return when (tag) {
                FULL_NAME_TAG -> Result.Ok<DistributionPointName, Error>(DistributionPointName.FullName(DerIterator.new<GeneralName>(value)))
                NAME_RELATIVE_TO_CRL_ISSUER_TAG -> Result.Ok<DistributionPointName, Error>(DistributionPointName.NameRelativeToCrlIssuer)
                else -> Result.Err<DistributionPointName, Error>(Error.BadDer)
            }
        }

        public val TYPE_ID: DerTypeId = DerTypeId.DistributionPointName
    }
}

/**
 * This is 1.3.6.1.4.1.11129.2.4.2, as defined in RFC6962
 *
 * In full this is:
 *
 * ```text
 * {iso(1) identified-organization(3) dod(6) internet(1)
 *  private(4) enterprise(1) google(11129) 2 4 2}
 * ```
 *
 * Note that the `oid` macro doesn't work for OIDs with any
 * limb greater than 7 bits, so this is a manual expansion.
 *
 * <https://datatracker.ietf.org/doc/html/rfc6962#section-3.3>
 */
public val SCT_LIST_OID: UByteArray = ubyteArrayOf((40u.toUByte() + 3u.toUByte()).toUByte(), 6u.toUByte(), 1u.toUByte(), 4u.toUByte(), 1u.toUByte(), 214u.toUByte(), 121u.toUByte(), 2u.toUByte(), 4u.toUByte(), 2u.toUByte())
