// port-lint: source cert.rs
package io.github.kotlinmania.rustlswebpki.cert

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.result.transpose
import io.github.kotlinmania.rustlang.core.str.fromUtf8
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.SubjectPublicKeyInfoDer
import io.github.kotlinmania.rustlspkitypes.servername.DnsName
import io.github.kotlinmania.rustlswebpki.der.BitStringFlags
import io.github.kotlinmania.rustlswebpki.der.CONSTRUCTED
import io.github.kotlinmania.rustlswebpki.der.CONTEXT_SPECIFIC
import io.github.kotlinmania.rustlswebpki.der.DerIterator
import io.github.kotlinmania.rustlswebpki.der.FromDer
import io.github.kotlinmania.rustlswebpki.der.TWO_BYTE_DER_SIZE
import io.github.kotlinmania.rustlswebpki.der.Tag
import io.github.kotlinmania.rustlswebpki.der.asn1Wrap
import io.github.kotlinmania.rustlswebpki.der.bitStringFlags
import io.github.kotlinmania.rustlswebpki.der.expectTag
import io.github.kotlinmania.rustlswebpki.der.nested
import io.github.kotlinmania.rustlswebpki.der.nestedOfMut
import io.github.kotlinmania.rustlswebpki.der.readTagAndGetValue
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.publicValuesEq
import io.github.kotlinmania.rustlswebpki.signeddata.SignedData
import io.github.kotlinmania.rustlswebpki.subjectname.GeneralName
import io.github.kotlinmania.rustlswebpki.subjectname.NameIterator
import io.github.kotlinmania.rustlswebpki.subjectname.dnsname.WildcardDnsNameRef
import io.github.kotlinmania.rustlswebpki.x509.DistributionPointName
import io.github.kotlinmania.rustlswebpki.x509.Extension
import io.github.kotlinmania.rustlswebpki.x509.SCT_LIST_OID
import io.github.kotlinmania.rustlswebpki.x509.UnknownExtensionPolicy
import io.github.kotlinmania.rustlswebpki.x509.rememberExtension
import io.github.kotlinmania.rustlswebpki.x509.setExtensionOnce
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

/**
 * A parsed X509 certificate.
 */
public open class Cert(
    internal var serial: Input,
    public var signedData: SignedData,
    internal var issuer: Input,
    public var validity: Input,
    internal var subject: Input,
    public var spki: Input,
    public var basicConstraints: Input?,
    // key usage (KU) extension (if any). When validating certificate revocation lists (CRLs) this
    // field will be consulted to determine if the cert is allowed to sign CRLs. For cert validation
    // this field is ignored (for more detail see in `verifyCert.rs` and
    // `checkIssuerIndependentProperties`).
    public var keyUsage: Input?,
    public var eku: Input?,
    public var nameConstraints: Input?,
    public var subjectAltName: Input?,
    internal var crlDistributionPoints: Input?,
    public var scts: Input?,
    internal var der: CertificateDer,
) {
    /**
     * Returns a list of valid DNS names provided in the subject alternative names extension
     *
     * This function must not be used to implement custom DNS name verification.
     * Checking that a certificate is valid for a given subject name should always be done with
     * [EndEntityCert.verifyIsValidForSubjectName].
     */
    public open fun validDnsNames(): Iterator<String> {
        return NameIterator.new(this.subjectAltName).mapNotNull(closure2@{ result ->
            val presentedId =
                when (val matchVal = (result.ok() ?: return@closure2 null)) {
                    is GeneralName.DnsName -> {
                        val (presented) = matchVal
                        presented
                    }
                    else -> {
                        return@closure2 null
                    }
                }
            // if the name could be converted to a DNS name, return it; otherwise,
            // keep going.
            val dnsStr = (fromUtf8(presentedId.asSliceLessSafe()).ok() ?: return@closure2 null)
            run {
                val matchVal1 = DnsName.tryFrom(dnsStr)
                when (matchVal1) { is Result.Ok<*, *> -> {
                    dnsStr
                }; is Result.Err<*, *> -> {
                    run {
                        val matchVal2 = WildcardDnsNameRef.tryFromAscii(presentedId.asSliceLessSafe())
                        when (matchVal2) { is Result.Ok<*, *> -> {
                            val wildcardDnsName = matchVal2.okValue()
                            wildcardDnsName.asStr()
                        }; is Result.Err<*, *> -> {
                            null
                        } }
                    }
                } }
            }
        })
    }

    /**
     * Returns a list of valid URI names provided in the subject alternative names extension
     *
     * This function returns URIs as strings without performing validation beyond checking that
     * they are valid UTF-8.
     */
    public open fun validUriNames(): Iterator<String> {
        return NameIterator.new(this.subjectAltName).mapNotNull(closure3@{ result ->
            val presentedId =
                when (val matchVal = (result.ok() ?: return@closure3 null)) {
                    is GeneralName.UniformResourceIdentifier -> {
                        val (presented) = matchVal
                        presented
                    }
                    else -> {
                        return@closure3 null
                    }
                }
            // if the URI can be converted to a valid UTF-8 string, return it; otherwise,
            // keep going.
            fromUtf8(presentedId.asSliceLessSafe()).ok()
        })
    }

    /**
     * Raw certificate serial number.
     *
     * This is in big-endian byte order, in twos-complement encoding.
     *
     * If the caller were to add an `INTEGER` tag and suitable length, this
     * would become a valid DER encoding.
     */
    public open fun serial(): List<UByte> = this.serial.asSliceLessSafe()

    /**
     * Raw DER-encoded certificate issuer.
     *
     * This does not include the outer `SEQUENCE` tag or length.
     */
    public open fun issuer(): List<UByte> = this.issuer.asSliceLessSafe()

    /**
     * Raw DER encoded certificate subject.
     *
     * This does not include the outer `SEQUENCE` tag or length.
     */
    public open fun subject(): List<UByte> = this.subject.asSliceLessSafe()

    /**
     * Get the RFC 5280-compliant [SubjectPublicKeyInfoDer] (SPKI) of this [Cert].
     *
     * This **does** include the outer `SEQUENCE` tag and length.
     */
    public open fun subjectPublicKeyInfo(): SubjectPublicKeyInfoDer {
        // Our SPKI representation contains only the content of the RFC 5280 SEQUENCE
        // So we wrap the SPKI contents back into a properly-encoded ASN.1 SEQUENCE
        return SubjectPublicKeyInfoDer.from(asn1Wrap(Tag.Sequence, this.spki.asSliceLessSafe()).asSlice())
    }

    /**
     * Returns an iterator over the certificate's cRLDistributionPoints extension values, if any.
     */
    public open fun crlDistributionPoints(): Iterator<Result<CrlDistributionPoint, Error>>? = this.crlDistributionPoints?.let({ DerIterator.new(it) })

    /**
     * Raw DER-encoded representation of the certificate.
     */
    public open fun der(): CertificateDer {
        return this.der.clone()
        // This is cheap, just cloning a reference.
    }

    public companion object {
        public fun forTrustAnchor(certDer: Input): Result<Cert, Error> = Cert.fromInput(certDer, UnknownExtensionPolicy.IgnoreCritical)

        public fun fromDer(certDer: Input): Result<Cert, Error> = Cert.fromInput(certDer, UnknownExtensionPolicy.default())

        public fun fromInput(certDer: Input, extPolicy: UnknownExtensionPolicy): Result<Cert, Error> {
            val (tbs, signedData) =
                when (val tryResult = certDer.readAll(Error.TrailingData(DerTypeId.Certificate), { certDer1 ->
                    nested(certDer1, Tag.Sequence, Error.TrailingData(DerTypeId.SignedData), { der ->
                        // limited to SEQUENCEs of size 2^16 or less.
                        SignedData.fromDer(der, TWO_BYTE_DER_SIZE)
                    })
                })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Cert, Error>(tryResult.errValue()) }
            return tbs.readAll(Error.TrailingData(DerTypeId.CertificateTbsCertificate), closure@{ tbs1 ->
                when (val tryResult = version3(tbs1)) {
                    is Result.Ok<*, *> -> tryResult.okValue()
                    is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue())
                }
                val serial = when (val tryResult = lenientCertificateSerialNumber(tbs1)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
                val signature = when (val tryResult = expectTag(tbs1, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
                // Note: In mozilla.pkix, the comparison is done based on the
                // normalized value (ignoring whether or not there is an optional NULL
                // parameter for RSA-based algorithms), so this may be too strict.
                if (!publicValuesEq(signature, signedData.algorithm)) {
                    return@closure Result.Err(Error.SignatureAlgorithmMismatch)
                }
                val issuer = when (val tryResult = expectTag(tbs1, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
                val validity = when (val tryResult = expectTag(tbs1, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
                val subject = when (val tryResult = expectTag(tbs1, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
                val spki = when (val tryResult = expectTag(tbs1, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
                // In theory there could be fields [1] issuerUniqueID and [2]
                // subjectUniqueID, but in practice there never are, and to keep the
                // code small and simple we don't accept any certificates that do
                // contain them.
                var cert = Cert(signedData = signedData, serial = serial, issuer = issuer, validity = validity, subject = subject, spki = spki, basicConstraints = null, keyUsage = null, eku = null, nameConstraints = null, subjectAltName = null, crlDistributionPoints = null, scts = null, der = CertificateDer.from(certDer.asSliceLessSafe()))
                // When used to read X509v3 Certificate.tbsCertificate.extensions, we allow
                // the extensions to be empty.  This is in spite of RFC5280:
                //
                // "If present, this field is a SEQUENCE of one or more certificate extensions."
                //
                // Unfortunately other implementations don't get this right, eg:
                // - https://github.com/golang/go/issues/52319
                // - https://github.com/openssl/openssl/issues/20877
                val ALLOW_EMPTY: Boolean = true
                if (!tbs1.atEnd()) {
                    when (val tryResult = nested(tbs1, Tag.ContextSpecificConstructed3, Error.TrailingData(DerTypeId.CertificateExtensions), { tagged ->
                        nestedOfMut(tagged, Tag.Sequence, Tag.Sequence, Error.TrailingData(DerTypeId.Extension), ALLOW_EMPTY, closure1@{ extension ->
                            rememberCertExtension(cert, when (val tryResult = Extension.fromDer(extension)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure1 Result.Err<R, Error>(tryResult.errValue()) }, extPolicy)
                        })
                    })) {
                        is Result.Ok<*, *> -> tryResult.okValue()
                        is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue())
                    }
                }
                Result.Ok<Cert, Error>(cert)
            })
        }
    }
}

// mozilla.pkix supports v1, v2, v3, and v4, including both the implicit
// (correct) and explicit (incorrect) encoding of v1. We allow only v3.
internal fun version3(input: Reader): Result<Unit, Error> {
    return nested(input, Tag.ContextSpecificConstructed0, Error.UnsupportedCertVersion, closure4@{ input1 ->
        val version = when (val tryResult = UByte.fromDer(input1)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure4 Result.Err<Unit, Error>(tryResult.errValue()) }
        if (version != 2) {
            // v3
            return@closure4 Result.Err<Unit, Error>(Error.UnsupportedCertVersion)
        }
        Result.Ok<Unit, Error>(Unit)
    })
}

public fun lenientCertificateSerialNumber(input: Reader): Result<Input, Error> {
    // https://tools.ietf.org/html/rfc5280#section-4.1.2.2:
    // * Conforming CAs MUST NOT use serialNumber values longer than 20 octets."
    // * "The serial number MUST be a positive integer [...]"
    //
    // However, we don't enforce these constraints, as there are widely-deployed trust anchors
    // and many X.509 implementations in common use that violate these constraints. This is called
    // out by the same section of RFC 5280 as cited above:
    // Note: Non-conforming CAs may issue certificates with serial numbers
    // that are negative or zero.  Certificate users SHOULD be prepared to
    // gracefully handle such certificates.
    return expectTag(input, Tag.Integer)
}

internal fun rememberCertExtension(cert: Cert, extension: Extension, extPolicy: UnknownExtensionPolicy): Result<Unit, Error> {
    // We don't do anything with certificate policies so we can safely ignore
    // all policy-related stuff. We assume that the policy-related extensions
    // are not marked critical.
    if (extension.id.asSliceLessSafe().contentEquals(SCT_LIST_OID)) {
        return setExtensionOnce(cert.scts, {
            extension.value.readAll(Error.BadDer, { value ->
                expectTag(value, Tag.OctetString)
            })
        })
    }
    return rememberExtension(extension, extPolicy, closure5@{ id ->
        val out =
            when (id) {
                // id-ce-keyUsage 2.5.29.15.
                15u.toUByte() -> cert.keyUsage
                // id-ce-subjectAltName 2.5.29.17
                17u.toUByte() -> cert.subjectAltName
                // id-ce-basicConstraints 2.5.29.19
                19u.toUByte() -> cert.basicConstraints
                // id-ce-nameConstraints 2.5.29.30
                30u.toUByte() -> cert.nameConstraints
                // id-ce-cRLDistributionPoints 2.5.29.31
                31u.toUByte() -> cert.crlDistributionPoints
                // id-ce-extKeyUsage 2.5.29.37
                37u.toUByte() -> cert.eku
                // Unsupported extension
                else -> {
                    return@closure5 extension.unsupported(extPolicy)
                }
            }
        setExtensionOnce(out, {
            extension.value.readAll(Error.BadDer, { value -> when (id) {
                15u.toUByte() -> Result.Ok<T, Error>(value.readBytesToEnd())
                else -> expectTag(value, Tag.Sequence)
            } })
        })
    })
}

/**
 * A certificate revocation list (CRL) distribution point, describing a source of
 * CRL information for a given certificate as described in RFC 5280 section 4.2.3.13[^1].
 *
 * [^1]: <https://datatracker.ietf.org/doc/html/rfc5280#section-4.2.1.13>
 */
public open class CrlDistributionPoint(
    /**
     * distributionPoint describes the location of CRL information.
     */
    public var distributionPoint: Input?,
    /**
     * reasons holds a bit flag set of certificate revocation reasons associated with the
     * CRL distribution point.
     */
    public var reasons: BitStringFlags?,
    /**
     * when the CRL issuer is not the certificate issuer, crlIssuer identifies the issuer of the
     * CRL.
     */
    public var crlIssuer: Input?,
) : FromDer<CrlDistributionPoint> {
    /**
     * Return the distribution point names (if any).
     */
    public open fun names(): Result<DistributionPointName?, Error> = this.distributionPoint?.let({ input -> DistributionPointName.fromDer(Reader.new(input)) }).transpose()

    public override fun fromDer(reader: Reader): Result<CrlDistributionPoint, Error> = Companion.fromDer(reader)

    public override val TYPE_ID: DerTypeId
        get() = Companion.TYPE_ID

    public companion object {
        public fun fromDer(reader: Reader): Result<CrlDistributionPoint, Error> {
            // RFC 5280 section §4.2.1.13:
            // A DistributionPoint consists of three fields, each of which is optional:
            // distributionPoint, reasons, and cRLIssuer.
            val result = CrlDistributionPoint(distributionPoint = null, reasons = null, crlIssuer = null)
            return nested(reader, Tag.Sequence, Error.TrailingData(CrlDistributionPoint.TYPE_ID), closure6@{ der ->
                val DISTRIBUTION_POINT_TAG: UByte = CONTEXT_SPECIFIC or CONSTRUCTED
                val REASONS_TAG: UByte = CONTEXT_SPECIFIC or 1u.toUByte()
                val CRL_ISSUER_TAG: UByte = CONTEXT_SPECIFIC or CONSTRUCTED or 2u.toUByte()
                while (!der.atEnd()) {
                    val (tag, value) = when (val tryResult = readTagAndGetValue(der)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure6 Result.Err<CrlDistributionPoint, Error>(tryResult.errValue()) }
                    when (tag) {
                        DISTRIBUTION_POINT_TAG -> {
                            when (val tryResult = setExtensionOnce(result.distributionPoint, { Result.Ok<T, Error>(value) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure6 Result.Err<CrlDistributionPoint, Error>(tryResult.errValue()) }
                        }
                        REASONS_TAG -> when (val tryResult = setExtensionOnce(result.reasons, {
                            bitStringFlags(value)
                        })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure6 Result.Err<CrlDistributionPoint, Error>(tryResult.errValue()) }
                        CRL_ISSUER_TAG -> when (val tryResult = setExtensionOnce(result.crlIssuer, { Result.Ok<T, Error>(value) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure6 Result.Err<CrlDistributionPoint, Error>(tryResult.errValue()) }
                        else -> {
                            return@closure6 Result.Err<CrlDistributionPoint, Error>(Error.BadDer)
                        }
                    }
                }
                // RFC 5280 section §4.2.1.13:
                // a DistributionPoint MUST NOT consist of only the reasons field; either distributionPoint or
                // cRLIssuer MUST be present.
                run {
                    val matchVal = Pair(result.distributionPoint, result.crlIssuer)
                    when {
                        matchVal.first == null && matchVal.second == null -> Result.Err<CrlDistributionPoint, Error>(Error.MalformedExtensions)
                        else -> Result.Ok<CrlDistributionPoint, Error>(result)
                    }
                }
            })
        }

        public val TYPE_ID: DerTypeId = DerTypeId.CrlDistributionPoint
    }
}
