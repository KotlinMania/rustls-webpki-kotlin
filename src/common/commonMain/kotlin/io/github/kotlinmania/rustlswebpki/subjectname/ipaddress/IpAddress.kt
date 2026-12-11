// port-lint: source subject_name/ip_address.rs
package io.github.kotlinmania.rustlswebpki.subjectname.ipaddress

import io.github.kotlinmania.rustlang.alloc.string.RustAllocString
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.core.mem.NativeHandleTypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlspkitypes.servername.IpAddr
import io.github.kotlinmania.rustlspkitypes.servername.ServerName
import io.github.kotlinmania.rustlswebpki.cert.Cert
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.error.InvalidNameContext
import io.github.kotlinmania.rustlswebpki.subjectname.GeneralName
import io.github.kotlinmania.rustlswebpki.subjectname.NameIterator
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

public fun verifyIpAddressNames(reference: IpAddr, cert: Cert): Result<Unit, Error> {
    val ipAddress =
        when (reference) {
            is IpAddr.V4 -> {
                val (ip) = reference
                Input.from(ip.asRef())
            }
            is IpAddr.V6 -> {
                val (ip1) = reference
                Input.from(ip1.asRef())
            }
        }
    val result =
        NameIterator.new(cert.subjectAltName).findMap(
            closure@{ result ->
                val name1 =
                    when (result) { is Result.Ok<*, *> -> {
                        val name = result.okValue()
                        name
                    }; is Result.Err<*, *> -> {
                        val err = result.errValue()
                        return@closure Result.Err(err)
                    } }
                val presentedId =
                    when (name1) {
                        is GeneralName.IpAddress -> {
                            val (presented) = name1
                            presented
                        }
                        else -> {
                            return@closure null
                        }
                    }
                when (presentedIdMatchesReferenceId(presentedId, ipAddress)) {
                    true -> Result.Ok<Unit, Error>(Unit)
                    false -> null
                }
            },
        )
    when {
        result != null -> {
            val result1 = result
            return result1
        }
        result == null -> {}
        else -> Result.Err<Unit, Error>(Error.CertNotValidForName(InvalidNameContext()))
    }
    return Result.Err<Unit, Error>(Error.CertNotValidForName(InvalidNameContext(expected = ServerName.from(reference), presented = Vec.from(NameIterator.new(cert.subjectAltName).mapNotNull({ result2 -> RustAllocString.from((when (val tryResult = result2.ok()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()); else -> error("Unexpected Result variant: $tryResult") }).toString()) }).toList(), NativeHandleTypeLayout<String>()))))
}

// https://tools.ietf.org/html/rfc5280#section-4.2.1.6 says:
// When the subjectAltName extension contains an iPAddress, the address
// MUST be stored in the octet string in "network byte order", as
// specified in [RFC791].  The least significant bit (LSB) of each octet
// is the LSB of the corresponding byte in the network address.  For IP
// version 4, as specified in [RFC791], the octet string MUST contain
// exactly four octets.  For IP version 6, as specified in
// [RFC2460], the octet string MUST contain exactly sixteen octets.
internal fun presentedIdMatchesReferenceId(presentedId: Input, referenceId: Input): Boolean {
    run {
        val matchVal = Pair(presentedId.len(), referenceId.len())
        when {
            matchVal.first == 4 && matchVal.second == 4 -> Unit
            matchVal.first == 16 && matchVal.second == 16 -> Unit
            else -> {
                return false
            }
        }
    }
    val presentedIpAddress = Reader.new(presentedId)
    val referenceIpAddress = Reader.new(referenceId)
    while (!presentedIpAddress.atEnd()) {
        val presentedIpAddressByte = presentedIpAddress.readByte().unwrap()
        val referenceIpAddressByte = referenceIpAddress.readByte().unwrap()
        if (presentedIpAddressByte != referenceIpAddressByte) {
            return false
        }
    }
    return true
}

// https://tools.ietf.org/html/rfc5280#section-4.2.1.10 says:
//
// For IPv4 addresses, the iPAddress field of GeneralName MUST contain
// eight (8) octets, encoded in the style of RFC 4632 (CIDR) to represent
// an address range [RFC4632].  For IPv6 addresses, the iPAddress field
// MUST contain 32 octets similarly encoded.  For example, a name
// constraint for "class C" subnet 192.0.2.0 is represented as the
// octets C0 00 02 00 FF FF FF 00, representing the CIDR notation
// 192.0.2.0/24 (mask 255.255.255.0).
public fun presentedIdMatchesConstraint(name: Input, constraint: Input): Result<Boolean, Error> {
    run {
        val matchVal = Pair(name.len(), constraint.len())
        when {
            matchVal.first == 4 && matchVal.second == 8 -> Unit
            matchVal.first == 16 && matchVal.second == 32 -> Unit
            // an IPv4 address never matches an IPv6 constraint, and vice versa.
            matchVal.first == 4 && matchVal.second == 32 -> {
                return Result.Ok<Boolean, Error>(false)
            }
            matchVal.first == 16 && matchVal.second == 8 -> {
                return Result.Ok<Boolean, Error>(false)
            }
            // invalid constraint length
            matchVal.first == 4 -> {
                return Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)
            }
            matchVal.first == 16 -> {
                return Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)
            }
            // invalid name length, or anything else
            else -> {
                return Result.Err<Boolean, Error>(Error.BadDer)
            }
        }
    }
    val (constraintAddress, constraintMask) =
        when (val tryResult = constraint.readAll(Error.BadDer, { value ->
            val address = value.readBytes(constraint.len() / 2).unwrap()
            val mask = value.readBytes(constraint.len() / 2).unwrap()
            Result.Ok<Boolean, Error>(Pair(address, mask))
        })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, Error>(tryResult.errValue()) }
    val name1 = Reader.new(name)
    val constraintAddress1 = Reader.new(constraintAddress)
    val constraintMask1 = Reader.new(constraintMask)
    var seenZeroBit = false
    while (true) {
        // Iterate through the name, constraint address, and constraint mask
        // a byte at a time.
        val nameByte = name1.readByte().unwrap()
        val constraintAddressByte = constraintAddress1.readByte().unwrap()
        val constraintMaskByte = constraintMask1.readByte().unwrap()
        // A valid mask consists of a sequence of 1 bits, followed by a
        // sequence of 0 bits.  Either sequence could be empty.
        val leading = constraintMaskByte.leadingOnes()
        val trailing = constraintMaskByte.trailingZeros()
        // At the resolution of a single octet, a valid mask is one where
        // leadingOnes() and trailingZeros() sums to 8.
        // This includes all-ones and all-zeroes.
        if (leading + trailing != 8) {
            return Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)
        }
        // There should be no bits set after the first octet with a zero bit is seen.
        if (seenZeroBit && constraintMaskByte != 0x00) {
            return Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)
        }
        // Note when a zero bit is seen for later octets.
        if (constraintMaskByte != 0xff) {
            seenZeroBit = true
        }
        if (((nameByte xor constraintAddressByte) and constraintMaskByte) != 0) {
            return Result.Ok<Boolean, Error>(false)
        }
        if (name1.atEnd()) {
            break
        }
    }
    return Result.Ok<Boolean, Error>(true)
}
