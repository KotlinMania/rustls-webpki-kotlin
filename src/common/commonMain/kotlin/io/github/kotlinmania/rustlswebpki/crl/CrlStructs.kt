package io.github.kotlinmania.rustlswebpki.crl

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.mem.FieldSpec
import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.mem.ReprKind
import io.github.kotlinmania.rustlang.core.mem.StructLayout
import io.github.kotlinmania.rustlang.core.mem.StructTypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.rustlswebpki.crl.types.CertRevocationList
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.publicValuesEq
import io.github.kotlinmania.rustlswebpki.verifycert.Budget
import io.github.kotlinmania.rustlswebpki.verifycert.PathNode
import io.github.kotlinmania.rustlswebpki.verifycert.Role
import io.github.kotlinmania.untrusted.Input

/**
 * Builds a RevocationOptions instance to control how revocation checking is performed.
 */
public open class RevocationOptionsBuilder(
    public var crls: List<CertRevocationList>,
    public var depth: RevocationCheckDepth,
    public var statusPolicy: UnknownStatusPolicy,
    public var expirationPolicy: ExpirationPolicy,
) {
    public open fun clone(): RevocationOptionsBuilder = RevocationOptionsBuilder(crls, depth, statusPolicy, expirationPolicy)

    override fun toString(): String = "RevocationOptionsBuilder(crls=$crls, depth=$depth, statusPolicy=$statusPolicy, expirationPolicy=$expirationPolicy)"

    /**
     * Customize the depth at which revocation checking will be performed, controlling
     * whether only the end-entity (leaf) certificate in the chain to a trust anchor will
     * have its revocation status checked, or whether the intermediate certificates will as well.
     */
    public open fun withDepth(depth: RevocationCheckDepth): RevocationOptionsBuilder {
        val selfMut = this.clone()
        selfMut.depth = depth
        return selfMut
    }

    /**
     * Customize whether unknown revocation status is an error, or permitted.
     */
    public open fun withStatusPolicy(policy: UnknownStatusPolicy): RevocationOptionsBuilder {
        val selfMut = this.clone()
        selfMut.statusPolicy = policy
        return selfMut
    }

    /**
     * Customize whether the CRL nextUpdate field (i.e. expiration) is enforced.
     */
    public open fun withExpirationPolicy(policy: ExpirationPolicy): RevocationOptionsBuilder {
        val selfMut = this.clone()
        selfMut.expirationPolicy = policy
        return selfMut
    }

    /**
     * Construct a [RevocationOptions] instance based on the builder's configuration.
     */
    public open fun build(): RevocationOptions = RevocationOptions(crls = this.crls, depth = this.depth, statusPolicy = this.statusPolicy, expirationPolicy = this.expirationPolicy)

    public companion object {
        /**
         * Create a builder that will perform revocation checking using the provided certificate
         * revocation lists (CRLs). At least one CRL must be provided.
         *
         * Use [RevocationOptionsBuilder.build] to create a [RevocationOptions] instance.
         *
         * By default revocation checking will be performed on both the end-entity (leaf) certificate
         * and intermediate certificates. This can be customized using the
         * [RevocationOptionsBuilder.withDepth] method.
         *
         * By default revocation checking will fail if the revocation status of a certificate cannot
         * be determined. This can be customized using the
         * [RevocationOptionsBuilder.withStatusPolicy] method.
         *
         * By default revocation checking will *not* fail if the verification time is beyond the time
         * in the CRL nextUpdate field. This can be customized using the
         * [RevocationOptionsBuilder.withExpirationPolicy] method.
         */
        public fun new(crls: List<CertRevocationList>): Result<RevocationOptionsBuilder, CrlsRequired> {
            if (crls.isEmpty()) {
                return Result.Err<RevocationOptionsBuilder, CrlsRequired>(CrlsRequired(Unit))
            }
            return Result.Ok<RevocationOptionsBuilder, CrlsRequired>(RevocationOptionsBuilder(crls = crls, depth = RevocationCheckDepth.Chain, statusPolicy = UnknownStatusPolicy.Deny, expirationPolicy = ExpirationPolicy.Ignore))
        }
    }
}

/**
 * Describes how revocation checking is performed, if at all. Can be constructed with a
 * [RevocationOptionsBuilder] instance.
 */
public open class RevocationOptions(
    public var crls: List<CertRevocationList>,
    public var depth: RevocationCheckDepth,
    public var statusPolicy: UnknownStatusPolicy,
    public var expirationPolicy: ExpirationPolicy,
) {
    public open fun clone(): RevocationOptions = RevocationOptions(crls, depth, statusPolicy, expirationPolicy)

    override fun toString(): String = "RevocationOptions(crls=$crls, depth=$depth, statusPolicy=$statusPolicy, expirationPolicy=$expirationPolicy)"

    public open fun check(path: PathNode, issuerSubject: Input, issuerSpki: Input, issuerKu: Input?, supportedSigAlgs: List<SignatureVerificationAlgorithm>, budget: Budget, time: UnixTime): Result<CertNotRevoked?, Error> {
        check(publicValuesEq(path.cert.issuer, issuerSubject))
        // If the policy only specifies checking EndEntity revocation state and we're looking at an
        // issuer certificate, return early without considering the certificate's revocation state.
        run {
            val matchVal = Pair(this.depth, path.role())
            if (matchVal.first == RevocationCheckDepth.EndEntity && matchVal.second == Role.Issuer) {
                return Result.Ok<CertNotRevoked?, Error>(null)
            } else {}
        }
        val crl = this.crls.find({ candidateCrl -> candidateCrl.authoritative(path) })
        val crl2 =
            run {
                val matchVal1 = Pair(crl, this.statusPolicy)
                when {
                    matchVal1.first != null -> {
                        val crl1 = matchVal1.first!!
                        crl1
                    }
                    // If the policy allows unknown, return Ok(None) to indicate that the certificate
                    // was not confirmed as CertNotRevoked, but that this isn't an error condition.
                    matchVal1.first == null && matchVal1.second == UnknownStatusPolicy.Allow -> {
                        return Result.Ok<CertNotRevoked?, Error>(null)
                    }
                    // Otherwise, this is an error condition based on the provided policy.
                    else -> {
                        return Result.Err<CertNotRevoked?, Error>(Error.UnknownRevocationStatus)
                    }
                }
            }
        // Verify the CRL signature with the issuer SPKI.
        // Note(Note): consider whether we can refactor so this happens once up-front, instead
        // of per-lookup.
        // https://github.com/rustls/webpki/issues/81
        when (val tryResult = crl2.verifySignature(supportedSigAlgs, issuerSpki, budget).mapErr(::crlSignatureErr)) {
            is Result.Ok<*, *> -> tryResult.okValue()
            is Result.Err<*, *> -> return Result.Err<CertNotRevoked?, Error>(tryResult.errValue())
        }
        if (this.expirationPolicy == ExpirationPolicy.Enforce) {
            when (val tryResult = crl2.checkExpiration(time)) {
                is Result.Ok<*, *> -> tryResult.okValue()
                is Result.Err<*, *> -> return Result.Err<CertNotRevoked?, Error>(tryResult.errValue())
            }
        }
        // Verify that if the issuer has a KeyUsage bitstring it asserts cRLSign.
        when (val tryResult = KeyUsageMode.CrlSign.check(issuerKu)) {
            is Result.Ok<*, *> -> tryResult.okValue()
            is Result.Err<*, *> -> return Result.Err<CertNotRevoked?, Error>(tryResult.errValue())
        }
        // Try to find the cert serial in the verified CRL contents.
        val certSerial = path.cert.serial.asSliceLessSafe()
        return when (when (val tryResult = crl2.findSerial(certSerial)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertNotRevoked?, Error>(tryResult.errValue()) }) {
            null -> Result.Ok<CertNotRevoked?, Error>(CertNotRevoked.assertion())
            else -> Result.Err<CertNotRevoked?, Error>(Error.CertRevoked)
        }
    }

    public companion object
}

// Zero-sized marker type representing positive assertion that revocation status was checked
// for a certificate and the result was that the certificate is not revoked.
public open class CertNotRevoked(
    public var value: Unit,
) {
    public var field0: Unit
        get() = value
        set(v) {
            value = v
        }

    public companion object {
        public val TYPE_LAYOUT: StructTypeLayout<CertNotRevoked> =
            StructTypeLayout(
                StructLayout.compute(
                    name = "CertNotRevoked",
                    fields = listOf(
                        FieldSpec("value", 0L, 1L),
                    ),
                    repr = ReprKind.RUST,
                ),
                { addr ->
                    CertNotRevoked(
                        (PrimitiveLayouts.UNIT).readNative(addr),
                    )
                },
                { addr, value ->
                    (PrimitiveLayouts.UNIT).writeNative(addr, value.value)
                },
            )

        public fun typeLayout(): StructTypeLayout<CertNotRevoked> = TYPE_LAYOUT

        // Construct a CertNotRevoked marker.
        public fun assertion(): CertNotRevoked = CertNotRevoked(Unit)
    }
}

/**
 * An opaque error indicating the caller must provide at least one CRL when building a
 * [RevocationOptions] instance.
 */
public open class CrlsRequired(
    public var value: Unit,
) {
    public var field0: Unit
        get() = value
        set(v) {
            value = v
        }

    public open fun clone(): CrlsRequired = CrlsRequired(value)

    override fun toString(): String = "CrlsRequired(value=$value)"

    public companion object {
        public val TYPE_LAYOUT: StructTypeLayout<CrlsRequired> =
            StructTypeLayout(
                StructLayout.compute(
                    name = "CrlsRequired",
                    fields = listOf(
                        FieldSpec("value", 0L, 1L),
                    ),
                    repr = ReprKind.RUST,
                ),
                { addr ->
                    CrlsRequired(
                        (PrimitiveLayouts.UNIT).readNative(addr),
                    )
                },
                { addr, value ->
                    (PrimitiveLayouts.UNIT).writeNative(addr, value.value)
                },
            )

        public fun typeLayout(): StructTypeLayout<CrlsRequired> = TYPE_LAYOUT
    }
}
