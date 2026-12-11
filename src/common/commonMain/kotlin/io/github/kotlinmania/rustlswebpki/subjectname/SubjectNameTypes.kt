package io.github.kotlinmania.rustlswebpki.subjectname

import io.github.kotlinmania.rustlang.alloc.string.RustAllocString
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlswebpki.der.CONSTRUCTED
import io.github.kotlinmania.rustlswebpki.der.CONTEXT_SPECIFIC
import io.github.kotlinmania.rustlswebpki.der.FromDer
import io.github.kotlinmania.rustlswebpki.der.readTagAndGetValue
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

public sealed class Subtrees {
    public data object Permitted : Subtrees()
    public data object Excluded : Subtrees()

    public fun rustEquals(other: Subtrees): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
            Permitted -> 0
            Excluded -> 1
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

// It is *not* valid to derive `Eq`, `PartialEq, etc. for this type. In
// particular, for the types of `GeneralName`s that we don't understand, we
// don't even store the value. Also, the meaning of a `GeneralName` in a name
// constraint is different than the meaning of the identically-represented
// `GeneralName` in other contexts.
public sealed class GeneralName : FromDer<GeneralName> {
    public data class DnsName(
        public var value: Input,
    ) : GeneralName()
    public data object DirectoryName : GeneralName()
    public data class IpAddress(
        public var value: Input,
    ) : GeneralName()
    public data class UniformResourceIdentifier(
        public var value: Input,
    ) : GeneralName()

    // The value is the `tag & ~(der.CONTEXT_SPECIFIC | der.CONSTRUCTED)` so
    // that the name constraint checking matches tags regardless of whether
    // those bits are set.
    public data class Unsupported(
        public var value: UByte,
    ) : GeneralName()

    public override fun fromDer(reader: Reader): Result<GeneralName, Error> = Companion.fromDer(reader)

    public override val TYPE_ID: DerTypeId
        get() = Companion.TYPE_ID

    public open fun fmt(f: StringBuilder): Result<Unit, io.github.kotlinmania.rustlang.core.fmt.Error> =
        when (this) {
            is GeneralName.DnsName -> {
                val (name) = this
                run {
                    f.append("DnsName(\"${RustAllocString.fromUtf8Lossy(name.asSliceLessSafe())}\")")
                    Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
                }
            }
            GeneralName.DirectoryName -> run {
                f.append("DirectoryName")
                Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
            }
            is GeneralName.IpAddress -> {
                val (ip) = this
                run {
                    f.append("IpAddress(${IpAddrSlice(ip.asSliceLessSafe())})")
                    Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
                }
            }
            is GeneralName.UniformResourceIdentifier -> {
                val (uri) = this
                run {
                    f.append("UniformResourceIdentifier(\"${RustAllocString.fromUtf8Lossy(uri.asSliceLessSafe())}\")")
                    Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
                }
            }
            is GeneralName.Unsupported -> {
                val (tag) = this
                run {
                    f.append("Unsupported(0x$tag)")
                    Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
                }
            }
        }

    public companion object {
        public fun fromDer(reader: Reader): Result<GeneralName, Error> {
            val OTHER_NAME_TAG: UByte = CONTEXT_SPECIFIC or CONSTRUCTED or 0u.toUByte()
            val RFC822_NAME_TAG: UByte = CONTEXT_SPECIFIC or 1u.toUByte()
            val DNS_NAME_TAG: UByte = CONTEXT_SPECIFIC or 2u.toUByte()
            val X400_ADDRESS_TAG: UByte = CONTEXT_SPECIFIC or CONSTRUCTED or 3u.toUByte()
            val DIRECTORY_NAME_TAG: UByte = CONTEXT_SPECIFIC or CONSTRUCTED or 4u.toUByte()
            val EDI_PARTY_NAME_TAG: UByte = CONTEXT_SPECIFIC or CONSTRUCTED or 5u.toUByte()
            val UNIFORM_RESOURCE_IDENTIFIER_TAG: UByte = CONTEXT_SPECIFIC or 6u.toUByte()
            val IP_ADDRESS_TAG: UByte = CONTEXT_SPECIFIC or 7u.toUByte()
            val REGISTERED_ID_TAG: UByte = CONTEXT_SPECIFIC or 8u.toUByte()
            val (tag, value) = when (val tryResult = readTagAndGetValue(reader)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<GeneralName, Error>(tryResult.errValue()) }
            return Result.Ok<GeneralName, Error>(when (tag) {
                DNS_NAME_TAG -> GeneralName.DnsName(value)
                DIRECTORY_NAME_TAG -> GeneralName.DirectoryName
                IP_ADDRESS_TAG -> GeneralName.IpAddress(value)
                UNIFORM_RESOURCE_IDENTIFIER_TAG -> GeneralName.UniformResourceIdentifier(value)
                OTHER_NAME_TAG, RFC822_NAME_TAG, X400_ADDRESS_TAG, EDI_PARTY_NAME_TAG, REGISTERED_ID_TAG -> GeneralName.Unsupported(tag and (CONTEXT_SPECIFIC or CONSTRUCTED).inv())
                else -> {
                    return Result.Err<GeneralName, Error>(Error.BadDer)
                }
            })
        }

        public val TYPE_ID: DerTypeId = DerTypeId.GeneralName
    }
}
