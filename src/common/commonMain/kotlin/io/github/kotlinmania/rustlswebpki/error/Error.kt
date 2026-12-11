// port-lint: source error.rs
package io.github.kotlinmania.rustlswebpki.error

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.string.RustAllocString
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.core.ops.controlflow.ControlFlow
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.rustlspkitypes.algid.AlgorithmIdentifier
import io.github.kotlinmania.rustlspkitypes.servername.ServerName
import io.github.kotlinmania.rustlswebpki.verifycert.RequiredEkuNotFoundContext

/**
 * An error that occurs during certificate validation or name validation.
 */
public sealed class Error : io.github.kotlinmania.rustlang.core.error.Error {
    /**
     * The encoding of some ASN.1 DER-encoded item is invalid.
     */
    public data object BadDer : Error()

    /**
     * The encoding of an ASN.1 DER-encoded time is invalid.
     */
    public data object BadDerTime : Error()

    /**
     * A CA certificate is being used as an end-entity certificate.
     */
    public data object CaUsedAsEndEntity : Error()

    /**
     * A certificate's public key is explicitly distrusted.
     */
    public data object CertDistrusted : Error()

    /**
     * The certificate is expired; i.e. the time it is being validated for is
     * later than the certificate's notAfter time.
     */
    public data class CertExpired(
        public var time: UnixTime,
        public var notAfter: UnixTime,
    ) : Error()

    /**
     * The certificate is not valid for the name it is being validated for.
     */
    public data class CertNotValidForName(
        public var value: InvalidNameContext,
    ) : Error()

    /**
     * The certificate is not valid yet; i.e. the time it is being validated
     * for is earlier than the certificate's notBefore time.
     */
    public data class CertNotValidYet(
        public var time: UnixTime,
        public var notBefore: UnixTime,
    ) : Error()

    /**
     * The certificate, or one of its issuers, has been revoked.
     */
    public data object CertRevoked : Error()

    /**
     * The CRL is expired; i.e. the verification time is not before the time
     * in the CRL nextUpdate field.
     */
    public data class CrlExpired(
        public var time: UnixTime,
        public var nextUpdate: UnixTime,
    ) : Error()

    /**
     * The certificate has an Extended Key Usage extension without any EKU values.
     */
    public data object EmptyEkuExtension : Error()

    /**
     * An end-entity certificate is being used as a CA certificate.
     */
    public data object EndEntityUsedAsCa : Error()

    /**
     * An X.509 extension is invalid.
     */
    public data object ExtensionValueInvalid : Error()

    /**
     * The certificate validity period (notBefore, notAfter) is invalid; e.g.
     * the notAfter time is earlier than the notBefore time.
     */
    public data object InvalidCertValidity : Error()

    /**
     * A CRL number extension was invalid:
     *  - it was mis-encoded
     *  - it was negative
     *  - it was too long
     */
    public data object InvalidCrlNumber : Error()

    /**
     * A iPAddress name constraint was invalid:
     * - it had a sparse network mask (ie, cannot be written in CIDR form).
     * - it was too long or short
     */
    public data object InvalidNetworkMaskConstraint : Error()

    /**
     * A serial number was invalid:
     *  - it was misencoded
     *  - it was negative
     *  - it was too long
     */
    public data object InvalidSerialNumber : Error()

    /**
     * The CRL signature is invalid for the issuer's public key.
     */
    public data object InvalidCrlSignatureForPublicKey : Error()

    /**
     * The signature is invalid for the given public key.
     */
    public data object InvalidSignatureForPublicKey : Error()

    /**
     * A CRL was signed by an issuer that has a KeyUsage bitstring that does not include
     * the cRLSign key usage bit.
     */
    public data object IssuerNotCrlSigner : Error()

    /**
     * A presented or reference DNS identifier was malformed, potentially
     * containing invalid characters or invalid labels.
     */
    public data object MalformedDnsIdentifier : Error()

    /**
     * The certificate extensions are malformed.
     *
     * In particular, webpki requires the DNS name(s) be in the subjectAltName
     * extension as required by the CA/Browser Forum Baseline Requirements
     * and as recommended by RFC6125.
     */
    public data object MalformedExtensions : Error()

    /**
     * A name constraint was malformed, potentially containing invalid characters or
     * invalid labels.
     */
    public data object MalformedNameConstraint : Error()

    /**
     * The maximum number of name constraint comparisons has been reached.
     */
    public data object MaximumNameConstraintComparisonsExceeded : Error()

    /**
     * The maximum number of internal path building calls has been reached. Path complexity is too great.
     */
    public data object MaximumPathBuildCallsExceeded : Error()

    /**
     * The path search was terminated because it became too deep.
     */
    public data object MaximumPathDepthExceeded : Error()

    /**
     * The maximum number of signature checks has been reached. Path complexity is too great.
     */
    public data object MaximumSignatureChecksExceeded : Error()

    /**
     * The certificate violates one or more name constraints.
     */
    public data object NameConstraintViolation : Error()

    /**
     * The certificate violates one or more path length constraints.
     */
    public data object PathLenConstraintViolated : Error()

    /**
     * The certificate is not valid for the Extended Key Usage for which it is
     * being validated.
     */
    public data object RequiredEkuNotFound : Error()

    /**
     * The certificate is not valid for the Extended Key Usage for which it is
     * being validated.
     */
    public data class RequiredEkuNotFoundContext(
        public var value: io.github.kotlinmania.rustlswebpki.verifycert.RequiredEkuNotFoundContext,
    ) : Error()

    /**
     * The algorithm in the TBSCertificate "signature" field of a certificate
     * does not match the algorithm in the signature of the certificate.
     */
    public data object SignatureAlgorithmMismatch : Error()

    /**
     * Trailing data was found while parsing DER-encoded input for the named type.
     */
    public data class TrailingData(
        public var value: DerTypeId,
    ) : Error()

    /**
     * A valid issuer for the certificate could not be found.
     */
    public data object UnknownIssuer : Error()

    /**
     * The certificate's revocation status could not be determined.
     */
    public data object UnknownRevocationStatus : Error()

    /**
     * The certificate is not a v3 X.509 certificate.
     *
     * This error may be also reported if the certificate version field
     * is malformed.
     */
    public data object UnsupportedCertVersion : Error()

    /**
     * The certificate contains an unsupported critical extension.
     */
    public data object UnsupportedCriticalExtension : Error()

    /**
     * The CRL contains an issuing distribution point with no distribution point name,
     * or a distribution point name relative to an issuer.
     */
    public data object UnsupportedCrlIssuingDistributionPoint : Error()

    /**
     * The CRL is not a v2 X.509 CRL.
     *
     * The RFC 5280 web PKI profile mandates only version 2 be used. See section
     * 5.1.2.1 for more information.
     *
     * This error may also be reported if the CRL version field is malformed.
     */
    public data object UnsupportedCrlVersion : Error()

    /**
     * The CRL is an unsupported "delta" CRL.
     */
    public data object UnsupportedDeltaCrl : Error()

    /**
     * The CRL contains unsupported "indirect" entries.
     */
    public data object UnsupportedIndirectCrl : Error()

    /**
     * The `ServerName` contained an unsupported type of value.
     */
    public data object UnsupportedNameType : Error()

    /**
     * The revocation reason is not in the set of supported revocation reasons.
     */
    public data object UnsupportedRevocationReason : Error()

    /**
     * The CRL is partitioned by revocation reasons.
     */
    public data object UnsupportedRevocationReasonsPartitioning : Error()

    /**
     * The signature algorithm for a signature over a CRL is not in the set of supported
     * signature algorithms given.
     */
    public data object UnsupportedCrlSignatureAlgorithm : Error()

    /**
     * The signature algorithm for a signature is not in the set of supported
     * signature algorithms given.
     */
    public data class UnsupportedCrlSignatureAlgorithmContext(
        public var value: io.github.kotlinmania.rustlswebpki.error.UnsupportedSignatureAlgorithmContext,
    ) : Error()

    /**
     * The signature algorithm for a signature is not in the set of supported
     * signature algorithms given.
     */
    public data object UnsupportedSignatureAlgorithm : Error()

    /**
     * The signature algorithm for a signature is not in the set of supported
     * signature algorithms given.
     */
    public data class UnsupportedSignatureAlgorithmContext(
        public var value: io.github.kotlinmania.rustlswebpki.error.UnsupportedSignatureAlgorithmContext,
    ) : Error()

    /**
     * The CRL signature's algorithm does not match the algorithm of the issuer
     * public key it is being validated for. This may be because the public key
     * algorithm's OID isn't recognized (e.g. DSA), or the public key
     * algorithm's parameters don't match the supported parameters for that
     * algorithm (e.g. ECC keys for unsupported curves), or the public key
     * algorithm and the signature algorithm simply don't match (e.g.
     * verifying an RSA signature with an ECC public key).
     */
    public data object UnsupportedCrlSignatureAlgorithmForPublicKey : Error()

    /**
     * The signature's algorithm does not match the algorithm of the public
     * key it is being validated for. This may be because the public key
     * algorithm's OID isn't recognized (e.g. DSA), or the public key
     * algorithm's parameters don't match the supported parameters for that
     * algorithm (e.g. ECC keys for unsupported curves), or the public key
     * algorithm and the signature algorithm simply don't match (e.g.
     * verifying an RSA signature with an ECC public key).
     */
    public data class UnsupportedCrlSignatureAlgorithmForPublicKeyContext(
        public var value: io.github.kotlinmania.rustlswebpki.error.UnsupportedSignatureAlgorithmForPublicKeyContext,
    ) : Error()

    /**
     * The signature's algorithm does not match the algorithm of the public
     * key it is being validated for. This may be because the public key
     * algorithm's OID isn't recognized (e.g. DSA), or the public key
     * algorithm's parameters don't match the supported parameters for that
     * algorithm (e.g. ECC keys for unsupported curves), or the public key
     * algorithm and the signature algorithm simply don't match (e.g.
     * verifying an RSA signature with an ECC public key).
     */
    public data object UnsupportedSignatureAlgorithmForPublicKey : Error()

    /**
     * The signature's algorithm does not match the algorithm of the public
     * key it is being validated for. This may be because the public key
     * algorithm's OID isn't recognized (e.g. DSA), or the public key
     * algorithm's parameters don't match the supported parameters for that
     * algorithm (e.g. ECC keys for unsupported curves), or the public key
     * algorithm and the signature algorithm simply don't match (e.g.
     * verifying an RSA signature with an ECC public key).
     */
    public data class UnsupportedSignatureAlgorithmForPublicKeyContext(
        public var value: io.github.kotlinmania.rustlswebpki.error.UnsupportedSignatureAlgorithmForPublicKeyContext,
    ) : Error()

    public fun rustEquals(other: Error): Boolean = this == other

    // Compare the Error with the new error by rank, returning the higher rank of the two as
    // the most specific error.
    public open fun mostSpecific(new: Error): Error {
        // Assign an error a numeric value ranking it by specificity.
        return if (this.rank() >= new.rank()) {} else {
            new
        }
    }

    // Return a numeric indication of how specific the error is, where an error with a higher rank
    // is considered more useful to an end user than an error with a lower rank. This is used by
    // Error.mostSpecific to compare two errors in order to return which is more specific.
    // We won't exceed u32 errors.
    public open fun rank(): UInt =
        when (this) {
            // Errors related to certificate validity
            is Error.CertNotValidYet, is Error.CertExpired -> 290u
            is Error.CertNotValidForName -> 280u
            Error.CertDistrusted, Error.CertRevoked, Error.UnknownRevocationStatus, is Error.CrlExpired -> 270u
            Error.InvalidCrlSignatureForPublicKey, Error.InvalidSignatureForPublicKey -> 260u
            Error.SignatureAlgorithmMismatch -> 250u
            Error.EmptyEkuExtension -> 245u
            Error.RequiredEkuNotFound -> 240u
            is Error.RequiredEkuNotFoundContext -> 240u
            Error.NameConstraintViolation -> 230u
            Error.PathLenConstraintViolated -> 220u
            Error.CaUsedAsEndEntity, Error.EndEntityUsedAsCa -> 210u
            Error.IssuerNotCrlSigner -> 200u
            // Errors related to supported features used in an invalid way.
            Error.InvalidCertValidity -> 190u
            Error.InvalidNetworkMaskConstraint -> 180u
            Error.InvalidSerialNumber -> 170u
            Error.InvalidCrlNumber -> 160u
            // Errors related to unsupported features.
            Error.UnsupportedCrlSignatureAlgorithmForPublicKey -> 150u
            is Error.UnsupportedCrlSignatureAlgorithmForPublicKeyContext -> 150u
            Error.UnsupportedSignatureAlgorithmForPublicKey -> 150u
            is Error.UnsupportedSignatureAlgorithmForPublicKeyContext -> 150u
            Error.UnsupportedCrlSignatureAlgorithm -> 140u
            is Error.UnsupportedCrlSignatureAlgorithmContext -> 140u
            Error.UnsupportedSignatureAlgorithm -> 140u
            is Error.UnsupportedSignatureAlgorithmContext -> 140u
            Error.UnsupportedCriticalExtension -> 130u
            Error.UnsupportedCertVersion -> 130u
            Error.UnsupportedCrlVersion -> 120u
            Error.UnsupportedDeltaCrl -> 110u
            Error.UnsupportedIndirectCrl -> 100u
            Error.UnsupportedNameType -> 95u
            Error.UnsupportedRevocationReason -> 90u
            Error.UnsupportedRevocationReasonsPartitioning -> 80u
            Error.UnsupportedCrlIssuingDistributionPoint -> 70u
            Error.MaximumPathDepthExceeded -> 61u
            // Errors related to malformed data.
            Error.MalformedDnsIdentifier -> 60u
            Error.MalformedNameConstraint -> 50u
            Error.MalformedExtensions -> 40u
            is Error.TrailingData -> 40u
            Error.ExtensionValueInvalid -> 30u
            // Generic DER errors.
            Error.BadDerTime -> 20u
            Error.BadDer -> 10u
            // Special case errors - not subject to ranking.
            Error.MaximumSignatureChecksExceeded -> 0u
            Error.MaximumPathBuildCallsExceeded -> 0u
            Error.MaximumNameConstraintComparisonsExceeded -> 0u
            // Default catch all error - should be renamed in the future.
            Error.UnknownIssuer -> 0u
        }

    /**
     * Returns true for errors that should be considered fatal during path building. Errors of
     * this class should halt any further path building and be returned immediately.
     */
    public open fun isFatal(): Boolean =
        when (this) {
            Error.MaximumSignatureChecksExceeded, Error.MaximumPathBuildCallsExceeded, Error.MaximumNameConstraintComparisonsExceeded -> true
            else -> false
        }

    public open fun fmt(f: StringBuilder): Result<Unit, io.github.kotlinmania.rustlang.core.fmt.Error> =
        run {
            f.append("${this}")
            Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
        }

    final override fun toString(): String = StringBuilder().also { this.fmt(it) }.toString()
}

public fun fromControlFlowErrorError(value: Error): ControlFlow<Error, Error> =
    when {
        // If an error is fatal, we've exhausted the potential for continued search.
        value.isFatal() -> {
            val err = value
            ControlFlow.Break<Error, Error>(err)
        }
        // Otherwise we've rejected one candidate chain, but may continue to search for others.
        else -> {
            val err1 = value
            ControlFlow.Continue<Error, Error>(err1)
        }
    }

/**
 * Additional context for the `CertNotValidForName` error variant.
 *
 * The contents of this type depend on whether the `alloc` feature is enabled.
 */
public open class InvalidNameContext internal constructor(
    /**
     * Expected server name.
     */
    public var expected: ServerName,
    presentedCtorArg: Vec<RustAllocString, Global>,
) {
    /**
     * The names presented in the end entity certificate.
     *
     * These are the subject names as present in the leaf certificate and may contain DNS names
     * with or without a wildcard label as well as IP address names.
     */
    public var presented: Vec<RustAllocString, Global> = presentedCtorArg
        internal set

    public open fun clone(): InvalidNameContext = InvalidNameContext(expected, presented)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is InvalidNameContext) return false
        if (this.expected != other.expected) return false
        if (this.presented != other.presented) return false
        return true
    }

    override fun hashCode(): Int {
        var result = this.expected.hashCode()
        result = 31 * result + this.presented.hashCode()
        return result
    }

    override fun toString(): String = "InvalidNameContext(expected=$expected, presented=$presented)"

    public companion object {
        public operator fun invoke(
            expected: ServerName,
            presented: Vec<RustAllocString, Global>,
        ): InvalidNameContext = InvalidNameContext(
            expected = expected,
            presentedCtorArg = presented,
        )
    }
}

/**
 * Additional context for the `UnsupportedSignatureAlgorithmForPublicKey` error variant.
 *
 * The contents of this type depend on whether the `alloc` feature is enabled.
 */
public open class UnsupportedSignatureAlgorithmForPublicKeyContext internal constructor(
    signatureAlgorithmIdCtorArg: Vec<UByte, Global>,
    publicKeyAlgorithmIdCtorArg: Vec<UByte, Global>,
) {
    /**
     * The signature algorithm OID.
     */
    public var signatureAlgorithmId: Vec<UByte, Global> = signatureAlgorithmIdCtorArg
        internal set

    /**
     * The public key algorithm OID.
     */
    public var publicKeyAlgorithmId: Vec<UByte, Global> = publicKeyAlgorithmIdCtorArg
        internal set

    public open fun clone(): UnsupportedSignatureAlgorithmForPublicKeyContext = UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId, publicKeyAlgorithmId)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is UnsupportedSignatureAlgorithmForPublicKeyContext) return false
        if (this.signatureAlgorithmId != other.signatureAlgorithmId) return false
        if (this.publicKeyAlgorithmId != other.publicKeyAlgorithmId) return false
        return true
    }

    override fun hashCode(): Int {
        var result = this.signatureAlgorithmId.hashCode()
        result = 31 * result + this.publicKeyAlgorithmId.hashCode()
        return result
    }

    override fun toString(): String = "UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId=$signatureAlgorithmId, publicKeyAlgorithmId=$publicKeyAlgorithmId)"

    public companion object {
        public operator fun invoke(
            signatureAlgorithmId: Vec<UByte, Global>,
            publicKeyAlgorithmId: Vec<UByte, Global>,
        ): UnsupportedSignatureAlgorithmForPublicKeyContext = UnsupportedSignatureAlgorithmForPublicKeyContext(
            signatureAlgorithmIdCtorArg = signatureAlgorithmId,
            publicKeyAlgorithmIdCtorArg = publicKeyAlgorithmId,
        )
    }
}

/**
 * Additional context for the `UnsupportedSignatureAlgorithm` error variant.
 *
 * The contents of this type depend on whether the `alloc` feature is enabled.
 */
public open class UnsupportedSignatureAlgorithmContext internal constructor(
    signatureAlgorithmIdCtorArg: Vec<UByte, Global>,
    supportedAlgorithmsCtorArg: Vec<AlgorithmIdentifier, Global>,
) {
    /**
     * The signature algorithm OID that was unsupported.
     */
    public var signatureAlgorithmId: Vec<UByte, Global> = signatureAlgorithmIdCtorArg
        internal set

    /**
     * Supported algorithms that were available for signature verification.
     */
    public var supportedAlgorithms: Vec<AlgorithmIdentifier, Global> = supportedAlgorithmsCtorArg
        internal set

    public open fun clone(): UnsupportedSignatureAlgorithmContext = UnsupportedSignatureAlgorithmContext(signatureAlgorithmId, supportedAlgorithms)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is UnsupportedSignatureAlgorithmContext) return false
        if (this.signatureAlgorithmId != other.signatureAlgorithmId) return false
        if (this.supportedAlgorithms != other.supportedAlgorithms) return false
        return true
    }

    override fun hashCode(): Int {
        var result = this.signatureAlgorithmId.hashCode()
        result = 31 * result + this.supportedAlgorithms.hashCode()
        return result
    }

    override fun toString(): String = "UnsupportedSignatureAlgorithmContext(signatureAlgorithmId=$signatureAlgorithmId, supportedAlgorithms=$supportedAlgorithms)"

    public companion object {
        public operator fun invoke(
            signatureAlgorithmId: Vec<UByte, Global>,
            supportedAlgorithms: Vec<AlgorithmIdentifier, Global>,
        ): UnsupportedSignatureAlgorithmContext = UnsupportedSignatureAlgorithmContext(
            signatureAlgorithmIdCtorArg = signatureAlgorithmId,
            supportedAlgorithmsCtorArg = supportedAlgorithms,
        )
    }
}

/**
 * Trailing data was found while parsing DER-encoded input for the named type.
 */
public sealed class DerTypeId {
    public data object BitString : DerTypeId()
    public data object Bool : DerTypeId()
    public data object Certificate : DerTypeId()
    public data object CertificateExtensions : DerTypeId()
    public data object CertificateTbsCertificate : DerTypeId()
    public data object CertRevocationList : DerTypeId()
    public data object CertRevocationListExtension : DerTypeId()
    public data object CrlDistributionPoint : DerTypeId()
    public data object CommonNameInner : DerTypeId()
    public data object CommonNameOuter : DerTypeId()
    public data object DistributionPointName : DerTypeId()
    public data object Extension : DerTypeId()
    public data object GeneralName : DerTypeId()
    public data object RevocationReason : DerTypeId()
    public data object Signature : DerTypeId()
    public data object SignatureAlgorithm : DerTypeId()
    public data object SignedData : DerTypeId()
    public data object SubjectPublicKeyInfo : DerTypeId()
    public data object Time : DerTypeId()
    public data object TrustAnchorV1 : DerTypeId()
    public data object TrustAnchorV1TbsCertificate : DerTypeId()
    public data object U8 : DerTypeId()
    public data object RevokedCertificate : DerTypeId()
    public data object RevokedCertificateExtension : DerTypeId()
    public data object RevokedCertEntry : DerTypeId()
    public data object IssuingDistributionPoint : DerTypeId()

    public fun rustEquals(other: DerTypeId): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
            BitString -> 0
            Bool -> 1
            Certificate -> 2
            CertificateExtensions -> 3
            CertificateTbsCertificate -> 4
            CertRevocationList -> 5
            CertRevocationListExtension -> 6
            CrlDistributionPoint -> 7
            CommonNameInner -> 8
            CommonNameOuter -> 9
            DistributionPointName -> 10
            Extension -> 11
            GeneralName -> 12
            RevocationReason -> 13
            Signature -> 14
            SignatureAlgorithm -> 15
            SignedData -> 16
            SubjectPublicKeyInfo -> 17
            Time -> 18
            TrustAnchorV1 -> 19
            TrustAnchorV1TbsCertificate -> 20
            U8 -> 21
            RevokedCertificate -> 22
            RevokedCertificateExtension -> 23
            RevokedCertEntry -> 24
            IssuingDistributionPoint -> 25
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
