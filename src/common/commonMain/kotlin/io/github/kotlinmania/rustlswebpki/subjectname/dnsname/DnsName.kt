// port-lint: source subject_name/dns_name.rs
package io.github.kotlinmania.rustlswebpki.subjectname.dnsname

import io.github.kotlinmania.rustlang.alloc.string.RustAllocString
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.core.char.methods.toAsciiLowercase
import io.github.kotlinmania.rustlang.core.mem.NativeHandleTypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.fromUtf8
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlspkitypes.servername.DnsName
import io.github.kotlinmania.rustlspkitypes.servername.InvalidDnsNameError
import io.github.kotlinmania.rustlspkitypes.servername.ServerName
import io.github.kotlinmania.rustlswebpki.cert.Cert
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.error.InvalidNameContext
import io.github.kotlinmania.rustlswebpki.subjectname.GeneralName
import io.github.kotlinmania.rustlswebpki.subjectname.NameIterator
import io.github.kotlinmania.rustlswebpki.subjectname.Subtrees
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

public fun verifyDnsNames(reference: DnsName, cert: Cert): Result<Unit, Error> {
    val dnsName = Input.from(reference.asRef().encodeToByteArray().map { it.toUByte() })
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
                        is GeneralName.DnsName -> {
                            val (presented) = name1
                            presented
                        }
                        else -> {
                            return@closure null
                        }
                    }
                run {
                    val matchVal = presentedIdMatchesReferenceId(presentedId, IdRole.Reference, dnsName)
                    when {
                        matchVal is Result.Ok && matchVal.okValue() == true -> Result.Ok<Unit, Error>(Unit)
                        matchVal is Result.Ok && matchVal.okValue() == false -> null
                        matchVal is Result.Err && matchVal.errValue() == Error.MalformedDnsIdentifier -> null
                        matchVal is Result.Err -> {
                            val e = matchVal.errValue()
                            Result.Err(e)
                        }
                        else -> error("unreachable")
                    }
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
    // Try to yield a more useful error. To avoid allocating on the happy path,
    // we reconstruct the same `NameIterator` and replay it.
    return Result.Err<Unit, Error>(Error.CertNotValidForName(InvalidNameContext(expected = ServerName.DnsName(reference.toOwned()), presented = Vec.from(NameIterator.new(cert.subjectAltName).mapNotNull({ result2 -> RustAllocString.from((when (val tryResult = result2.ok()) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()); else -> error("Unexpected Result variant: $tryResult") }).toString()) }).toList(), NativeHandleTypeLayout<String>()))))
}

/**
 * A reference to a DNS Name presented by a server that may include a wildcard.
 *
 * A `WildcardDnsNameRef` is guaranteed to be syntactically valid. The validity rules
 * are specified in [RFC 5280 Section 7.2], except that underscores are also
 * allowed.
 *
 * Additionally, while [RFC6125 Section 4.1] says that a wildcard label may be of the form
 * `<x> * <y>.<DNSID>`, where `<x>` and/or `<y>` may be empty, we follow a stricter policy common
 * to most validation libraries (e.g. NSS) and only accept wildcard labels that are exactly `*`.
 *
 * [RFC 5280 Section 7.2]: https://tools.ietf.org/html/rfc5280#section-7.2
 * [RFC 6125 Section 4.1]: https://www.rfc-editor.org/rfc/rfc6125#section-4.1
 */
public open class WildcardDnsNameRef(
    public var value: List<UByte>,
) {
    public var field0: List<UByte>
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): WildcardDnsNameRef = WildcardDnsNameRef(value)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is WildcardDnsNameRef) return false
        if (this.value != other.value) return false
        return true
    }

    override fun hashCode(): Int = this.value.hashCode()

    /**
     * Yields a reference to the DNS name as a `String`.
     */
    public open fun asStr(): String {
        // The unwrap won't fail because a `WildcardDnsNameRef` is guaranteed to be ASCII and
        // ASCII is a subset of UTF-8.
        return fromUtf8(this.value).unwrap()
    }

    public open fun fmt(f: StringBuilder): Result<Unit, io.github.kotlinmania.rustlang.core.fmt.Error> {
        f.append("WildcardDnsNameRef(\"")
        // Convert each byte of the underlying ASCII string to a `char` and
        // downcase it prior to formatting it. We avoid self.toOwned() since
        // it requires allocation.
        for (ch in this.value) {
            f.append(ch.toInt().toChar().toAsciiLowercase())
        }
        return run {
            f.append("\")")
            Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
        }
    }

    public companion object {
        /**
         * Constructs a `WildcardDnsNameRef` from the given input if the input is a
         * syntactically-valid DNS name.
         */
        public fun tryFromAscii(dnsName: List<UByte>): Result<WildcardDnsNameRef, InvalidDnsNameError> {
            if (!isValidDnsId(Input.from(dnsName), IdRole.Reference, Wildcards.Allow)) {
                return Result.Err<WildcardDnsNameRef, InvalidDnsNameError>(InvalidDnsNameError)
            }
            return Result.Ok<WildcardDnsNameRef, InvalidDnsNameError>(WildcardDnsNameRef(dnsName))
        }
    }
}

// We assume that both presentedDnsId and referenceDnsId are encoded in
// such a way that US-ASCII (7-bit) characters are encoded in one byte and no
// encoding of a non-US-ASCII character contains a code point in the range
// 0-127. For example, UTF-8 is OK but UTF-16 is not.
//
// RFC6125 says that a wildcard label may be of the form <x>*<y>.<DNSID>, where
// <x> and/or <y> may be empty. However, NSS requires <y> to be empty, and we
// follow NSS's stricter policy by accepting wildcards only of the form
// <x>*.<DNSID>, where <x> may be empty.
//
// An relative presented DNS ID matches both an absolute reference ID and a
// relative reference ID. Absolute presented DNS IDs are not supported:
//
// Presented ID   Reference ID  Result
// -------------------------------------
// example.com    example.com   Match
// example.com.   example.com   Mismatch
// example.com    example.com.  Match
// example.com.   example.com.  Mismatch
//
// There are more subtleties documented inline in the code.
//
// Name constraints ///////////////////////////////////////////////////////////
//
// This is all RFC 5280 has to say about dNSName constraints:
//
// DNS name restrictions are expressed as host.example.com.  Any DNS
// name that can be constructed by simply adding zero or more labels to
// the left-hand side of the name satisfies the name constraint.  For
// example, www.host.example.com would satisfy the constraint but
// host1.example.com would not.
//
// This lack of specificity has lead to a lot of uncertainty regarding
// subdomain matching. In particular, the following questions have been
// raised and answered:
//
// Q: Does a presented identifier equal (case insensitive) to the name
// constraint match the constraint? For example, does the presented
// ID "host.example.com" match a "host.example.com" constraint?
// A: Yes. RFC5280 says "by simply adding zero or more labels" and this
// is the case of adding zero labels.
//
// Q: When the name constraint does not start with ".", do subdomain
// presented identifiers match it? For example, does the presented
// ID "www.host.example.com" match a "host.example.com" constraint?
// A: Yes. RFC5280 says "by simply adding zero or more labels" and this
// is the case of adding more than zero labels. The example is the
// one from RFC 5280.
//
// Q: When the name constraint does not start with ".", does a
// non-subdomain prefix match it? For example, does "bigfoo.bar.com"
// match "foo.bar.com"? [4]
// A: No. We interpret RFC 5280's language of "adding zero or more labels"
// to mean that whole labels must be prefixed.
//
// (Note that the above three scenarios are the same as the RFC 6265
// domain matching rules [0].)
//
// Q: Is a name constraint that starts with "." valid, and if so, what
// semantics does it have? For example, does a presented ID of
// "www.example.com" match a constraint of ".example.com"? Does a
// presented ID of "example.com" match a constraint of ".example.com"?
// A: This implementation, NSS[1], and SChannel[2] all support a
// leading ".", but OpenSSL[3] does not yet. Amongst the
// implementations that support it, a leading "." is legal and means
// the same thing as when the "." is omitted, EXCEPT that a
// presented identifier equal (case insensitive) to the name
// constraint is not matched; i.e. presented dNSName identifiers
// must be subdomains. Some CAs in Mozilla's CA program (e.g. HARICA)
// have name constraints with the leading "." in their root
// certificates. The name constraints imposed on DCISS by Mozilla also
// have the it, so supporting this is a requirement for backward
// compatibility, even if it is not yet standardized. So, for example, a
// presented ID of "www.example.com" matches a constraint of
// ".example.com" but a presented ID of "example.com" does not.
//
// Q: Is there a way to prevent subdomain matches?
// A: Yes.
//
// Some people have proposed that dNSName constraints that do not
// start with a "." should be restricted to exact (case insensitive)
// matches. However, such a change of semantics from what RFC5280
// specifies would be a non-backward-compatible change in the case of
// permittedSubtrees constraints, and it would be a security issue for
// excludedSubtrees constraints.
//
// However, it can be done with a combination of permittedSubtrees and
// excludedSubtrees, e.g. "example.com" in permittedSubtrees and
// ".example.com" in excludedSubtrees.
//
// Q: Are name constraints allowed to be specified as absolute names?
// For example, does a presented ID of "example.com" match a name
// constraint of "example.com." and vice versa.
// A: Absolute names are not supported as presented IDs or name
// constraints. Only reference IDs may be absolute.
//
// Q: Is "" a valid dNSName constraint? If so, what does it mean?
// A: Yes. Any valid presented dNSName can be formed "by simply adding zero
// or more labels to the left-hand side" of "". In particular, an
// excludedSubtrees dNSName constraint of "" forbids all dNSNames.
//
// Q: Is "." a valid dNSName constraint? If so, what does it mean?
// A: No, because absolute names are not allowed (see above).
//
// [0] RFC 6265 (Cookies) Domain Matching rules:
// http://tools.ietf.org/html/rfc6265#section-5.1.3
// [1] NSS source code:
// https://mxr.mozilla.org/nss/source/lib/certdb/genname.c?rev=2a7348f013cb#1209
// [2] Description of SChannel's behavior from Microsoft:
// http://www.imc.org/ietf-pkix/mail-archive/msg04668.html
// [3] Proposal to add such support to OpenSSL:
// http://www.mail-archive.com/openssl-dev%40openssl.org/msg36204.html
// https://rt.openssl.org/Ticket/Display.html?id=3562
// [4] Feedback on the lack of clarify in the definition that never got
// incorporated into the spec:
// https://www.ietf.org/mail-archive/web/pkix/current/msg21192.html
public fun presentedIdMatchesReferenceId(presentedDnsId: Input, referenceDnsIdRole: IdRole, referenceDnsId: Input): Result<Boolean, Error> {
    if (!isValidDnsId(presentedDnsId, IdRole.Presented, Wildcards.Allow)) {
        return Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)
    }
    if (!isValidDnsId(referenceDnsId, referenceDnsIdRole, Wildcards.Deny)) {
        return Result.Err<Boolean, Error>(when (referenceDnsIdRole) {
            is IdRole.NameConstraint -> Error.MalformedNameConstraint
            else -> Error.MalformedDnsIdentifier
        })
    }
    val presented = Reader.new(presentedDnsId)
    val reference = Reader.new(referenceDnsId)
    when {
        referenceDnsIdRole == IdRole.Reference -> Unit
        referenceDnsIdRole is IdRole.NameConstraint && presentedDnsId.len() > referenceDnsId.len() -> {
            if (referenceDnsId.isEmpty()) {
                // An empty constraint matches everything.
                return Result.Ok<Boolean, Error>(true)
            }
            // If the reference ID starts with a dot then skip the prefix of
            // the presented ID and start the comparison at the position of
            // that dot. Examples:
            //
            // Matches     Doesn't Match
            // -----------------------------------------------------------
            // original presented ID:  www.example.com    badexample.com
            // skipped:  www                ba
            // presented ID w/o prefix:     .example.com      dexample.com
            // reference ID:     .example.com      .example.com
            //
            // If the reference ID does not start with a dot then we skip
            // the prefix of the presented ID but also verify that the
            // prefix ends with a dot. Examples:
            //
            // Matches     Doesn't Match
            // -----------------------------------------------------------
            // original presented ID:  www.example.com    badexample.com
            // skipped:  www                ba
            // must be '.':     .                 d
            // presented ID w/o prefix:      example.com       example.com
            // reference ID:      example.com       example.com
            //
            if (reference.peek(46u.toUByte())) {
                if (presented.skip(presentedDnsId.len() - referenceDnsId.len()).isErr()) {
                    error("unreachable")
                }
            } else {
                if (presented.skip(presentedDnsId.len() - referenceDnsId.len() - 1).isErr()) {
                    error("unreachable")
                }
                if (!(presented.readByte()).rustEquals(Result.Ok<Boolean, Error>(46u.toUByte()))) {
                    return Result.Ok<Boolean, Error>(false)
                }
            }
        }
        referenceDnsIdRole is IdRole.NameConstraint -> Unit
        else -> error("unreachable")
    }
    // Only allow wildcard labels that consist only of '*'.
    //
    // For permitted subtrees: ignore the wildcard label entirely; a wildcard SAN like
    // `*.example.com` can expand to names (like `evil.example.com`) that fall outside the
    // permitted subtree, so we must not treat it as contained.
    //
    // For excluded subtrees: we still expand the wildcard so that a SAN whose expansions could
    // reach into an excluded subtree is rejected (see CVE-2025-61727).
    if (presented.peek(42u.toUByte()) && referenceDnsIdRole != IdRole.NameConstraint(Subtrees.Permitted)) {
        if (presented.skip(1).isErr()) {
            error("unreachable")
        }
        while (true) {
            if (reference.readByte().isErr()) {
                return Result.Ok<Boolean, Error>(false)
            }
            if (reference.peek(46u.toUByte())) {
                break
            }
        }
    }
    while (true) {
        val presentedByte =
            run {
                val matchVal = Pair(presented.readByte(), reference.readByte())
                when {
                    matchVal.first is Result.Ok && matchVal.second is Result.Ok && asciiLower(matchVal.first.okValue()) == asciiLower(matchVal.second.okValue()) -> {
                        val p = matchVal.first.okValue()
                        p
                    }
                    else -> {
                        return Result.Ok<Boolean, Error>(false)
                    }
                }
            }
        if (presented.atEnd()) {
            // Don't allow presented IDs to be absolute.
            if (presentedByte == 46u.toUByte()) {
                return Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)
            }
            break
        }
    }
    // Allow a relative presented DNS ID to match an absolute reference DNS ID,
    // unless we're matching a name constraint.
    if (!reference.atEnd()) {
        if (
            !when (referenceDnsIdRole) {
                is IdRole.NameConstraint -> true
                else -> false
            }
        ) {
            run {
                val matchVal1 = reference.readByte()
                when {
                    matchVal1 is Result.Ok && matchVal1.okValue() == 46u.toUByte() -> Unit
                    else -> {
                        return Result.Ok<Boolean, Error>(false)
                    }
                }
            }
        }
        if (!reference.atEnd()) {
            return Result.Ok<Boolean, Error>(false)
        }
    }
    check(presented.atEnd())
    check(reference.atEnd())
    return Result.Ok<Boolean, Error>(true)
}

internal fun asciiLower(b: UByte): UByte =
    when (b) {
        in 65u.toUByte()..90u.toUByte() -> ((b + 97u.toUByte()).toUByte() - 65u.toUByte()).toUByte()
        else -> b
    }

public sealed class Wildcards {
    public data object Deny : Wildcards()
    public data object Allow : Wildcards()

    public fun rustEquals(other: Wildcards): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
            Deny -> 0
            Allow -> 1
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

public sealed class IdRole {
    public data object Reference : IdRole()
    public data object Presented : IdRole()
    public data class NameConstraint(
        public var value: Subtrees,
    ) : IdRole()

    public fun rustEquals(other: IdRole): Boolean = this == other
}

// https://tools.ietf.org/html/rfc5280#section-4.2.1.6:
//
// When the subjectAltName extension contains a domain name system
// label, the domain name MUST be stored in the dNSName (an IA5String).
// The name MUST be in the "preferred name syntax", as specified by
// Section 3.5 of [RFC1034] and as modified by Section 2.1 of
// [RFC1123].
//
// https://bugzilla.mozilla.org/showBug.cgi?id=1136616: As an exception to the
// requirement above, underscores are also allowed in names for compatibility.
internal fun isValidDnsId(hostname: Input, idRole: IdRole, allowWildcards: Wildcards): Boolean {
    // https://blogs.msdn.microsoft.com/oldnewthing/20120412-00/?p=7873/
    if (hostname.len() > 253) {
        return false
    }
    val input = Reader.new(hostname)
    if (
        when (idRole) {
            is IdRole.NameConstraint -> true
            else -> false
        } && input.atEnd()
    ) {
        return true
    }
    var dotCount = 0
    var labelLength = 0
    var labelIsAllNumeric = false
    var labelEndsWithHyphen = false
    // Only presented IDs are allowed to have wildcard labels. And, like
    // Chromium, be stricter than RFC 6125 requires by insisting that a
    // wildcard label consist only of '*'.
    val isWildcard = allowWildcards == Wildcards.Allow && input.peek(42u.toUByte())
    var isFirstByte = !isWildcard
    if (isWildcard) {
        if (!(input.readByte()).rustEquals(Result.Ok(42u.toUByte())) || !(input.readByte()).rustEquals(Result.Ok(46u.toUByte()))) {
            return false
        }
        dotCount += 1
    }
    while (true) {
        val MAX_LABEL_LENGTH: Int = 63
        run {
            val matchVal = input.readByte()
            when {
                matchVal is Result.Ok && matchVal.okValue() == 45u.toUByte() -> {
                    if (labelLength == 0) {
                        return false
                        // Labels must not start with a hyphen.
                    }
                    labelIsAllNumeric = false
                    labelEndsWithHyphen = true
                    labelLength += 1
                    if (labelLength > MAX_LABEL_LENGTH) {
                        return false
                    }
                }
                matchVal is Result.Ok && matchVal.okValue() in 48u.toUByte()..57u.toUByte() -> {
                    if (labelLength == 0) {
                        labelIsAllNumeric = true
                    }
                    labelEndsWithHyphen = false
                    labelLength += 1
                    if (labelLength > MAX_LABEL_LENGTH) {
                        return false
                    }
                }
                matchVal is Result.Ok && matchVal.okValue() in 97u.toUByte()..122u.toUByte() -> {
                    labelIsAllNumeric = false
                    labelEndsWithHyphen = false
                    labelLength += 1
                    if (labelLength > MAX_LABEL_LENGTH) {
                        return false
                    }
                }
                matchVal is Result.Ok && matchVal.okValue() in 65u.toUByte()..90u.toUByte() -> {
                    labelIsAllNumeric = false
                    labelEndsWithHyphen = false
                    labelLength += 1
                    if (labelLength > MAX_LABEL_LENGTH) {
                        return false
                    }
                }
                matchVal is Result.Ok && matchVal.okValue() == 95u.toUByte() -> {
                    labelIsAllNumeric = false
                    labelEndsWithHyphen = false
                    labelLength += 1
                    if (labelLength > MAX_LABEL_LENGTH) {
                        return false
                    }
                }
                matchVal is Result.Ok && matchVal.okValue() == 46u.toUByte() -> {
                    dotCount += 1
                    val nameConstrained =
                        when (idRole) {
                            is IdRole.NameConstraint -> true
                            else -> false
                        }
                    if (labelLength == 0 && (!nameConstrained || !isFirstByte)) {
                        return false
                    }
                    if (labelEndsWithHyphen) {
                        return false
                        // Labels must not end with a hyphen.
                    }
                    labelLength = 0
                }
                else -> {
                    return false
                }
            }
        }
        isFirstByte = false
        if (input.atEnd()) {
            break
        }
    }
    // Only reference IDs, not presented IDs or name constraints, may be
    // absolute.
    if (labelLength == 0 && idRole != IdRole.Reference) {
        return false
    }
    if (labelEndsWithHyphen) {
        return false
        // Labels must not end with a hyphen.
    }
    if (labelIsAllNumeric) {
        return false
        // Last label must not be all numeric.
    }
    if (isWildcard) {
        // If the DNS ID ends with a dot, the last dot signifies an absolute ID.
        val labelCount =
            if (labelLength == 0) {
                dotCount
            } else {
                dotCount + 1
            }
        // Like NSS, require at least two labels to follow the wildcard label.
        // Note: Allow the TrustDomain to control this on a per-eTLD+1 basis,
        // similar to Chromium. Even then, it might be better to still enforce
        // that there are at least two labels after the wildcard.
        if (labelCount < 3) {
            return false
        }
    }
    return true
}
