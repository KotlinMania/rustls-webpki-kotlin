// port-lint: source aws_lc_rs_algs.rs
package io.github.kotlinmania.rustlswebpki.awslcrsalgs

import io.github.kotlinmania.awslcrs.signature
import io.github.kotlinmania.awslcrs.signature.ECDSA_P256_SHA256_ASN1
import io.github.kotlinmania.awslcrs.signature.ECDSA_P256_SHA384_ASN1
import io.github.kotlinmania.awslcrs.signature.ECDSA_P256_SHA512_ASN1
import io.github.kotlinmania.awslcrs.signature.ECDSA_P384_SHA256_ASN1
import io.github.kotlinmania.awslcrs.signature.ECDSA_P384_SHA384_ASN1
import io.github.kotlinmania.awslcrs.signature.ECDSA_P384_SHA512_ASN1
import io.github.kotlinmania.awslcrs.signature.ECDSA_P521_SHA256_ASN1
import io.github.kotlinmania.awslcrs.signature.ECDSA_P521_SHA384_ASN1
import io.github.kotlinmania.awslcrs.signature.ECDSA_P521_SHA512_ASN1
import io.github.kotlinmania.awslcrs.signature.RSA_PKCS1_2048_8192_SHA256
import io.github.kotlinmania.awslcrs.signature.RSA_PKCS1_2048_8192_SHA384
import io.github.kotlinmania.awslcrs.signature.RSA_PKCS1_2048_8192_SHA512
import io.github.kotlinmania.awslcrs.signature.RSA_PKCS1_3072_8192_SHA384
import io.github.kotlinmania.awslcrs.signature.RSA_PSS_2048_8192_SHA256
import io.github.kotlinmania.awslcrs.signature.RSA_PSS_2048_8192_SHA384
import io.github.kotlinmania.awslcrs.signature.RSA_PSS_2048_8192_SHA512
import io.github.kotlinmania.awslcrs.signature.UnparsedPublicKey
import io.github.kotlinmania.awslcrs.signature.VerificationAlgorithm
import io.github.kotlinmania.awslcrs.tryFipsMode
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlspkitypes.InvalidSignature
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import io.github.kotlinmania.rustlspkitypes.algid.AlgorithmIdentifier
import io.github.kotlinmania.rustlspkitypes.algid.ECDSA_P256
import io.github.kotlinmania.rustlspkitypes.algid.ECDSA_P384
import io.github.kotlinmania.rustlspkitypes.algid.ECDSA_P521
import io.github.kotlinmania.rustlspkitypes.algid.ECDSA_SHA256
import io.github.kotlinmania.rustlspkitypes.algid.ECDSA_SHA384
import io.github.kotlinmania.rustlspkitypes.algid.ECDSA_SHA512
import io.github.kotlinmania.rustlspkitypes.algid.ED25519
import io.github.kotlinmania.rustlspkitypes.algid.ML_DSA_44
import io.github.kotlinmania.rustlspkitypes.algid.ML_DSA_65
import io.github.kotlinmania.rustlspkitypes.algid.ML_DSA_87
import io.github.kotlinmania.rustlspkitypes.algid.RSA_ENCRYPTION
import io.github.kotlinmania.rustlspkitypes.algid.RSA_PKCS1_SHA256
import io.github.kotlinmania.rustlspkitypes.algid.RSA_PKCS1_SHA384
import io.github.kotlinmania.rustlspkitypes.algid.RSA_PKCS1_SHA512
import io.github.kotlinmania.rustlspkitypes.algid.RSA_PSS_SHA256
import io.github.kotlinmania.rustlspkitypes.algid.RSA_PSS_SHA384
import io.github.kotlinmania.rustlspkitypes.algid.RSA_PSS_SHA512
import kotlin.io.encoding.Base64

// nb. aws-lc-rs has an API that is broadly compatible with *ring*,
// so this is very similar to ringAlgs.rs.

/**
 * A `SignatureVerificationAlgorithm` implemented using aws-lc-rs.
 */
public open class AwsLcRsAlgorithm(
    internal var publicKeyAlgId: AlgorithmIdentifier,
    internal var signatureAlgId: AlgorithmIdentifier,
    public var verificationAlg: VerificationAlgorithm,
) : SignatureVerificationAlgorithm {
    override fun toString(): String = "AwsLcRsAlgorithm(publicKeyAlgId=$publicKeyAlgId, signatureAlgId=$signatureAlgId, verificationAlg=$verificationAlg)"

    public open fun publicKeyAlgId(): AlgorithmIdentifier = this.publicKeyAlgId

    public open fun signatureAlgId(): AlgorithmIdentifier = this.signatureAlgId

    public override fun verifySignature(publicKey: List<UByte>, message: List<UByte>, signature: List<UByte>): Result<Unit, InvalidSignature> {
        if (
            when (this.publicKeyAlgId) {
                ECDSA_P256, ECDSA_P384, ECDSA_P521 -> true
                else -> false
            }
        ) {
            // Restrict the allowed encodings of EC public keys.
            //
            // "The first octet of the OCTET STRING indicates whether the key is
            // compressed or uncompressed.  The uncompressed form is indicated
            // by 0x04 and the compressed form is indicated by either 0x02 or
            // 0x03 (see 2.3.3 in [SEC1]).  The public key MUST be rejected if
            // any other value is included in the first octet."
            // -- <https://datatracker.ietf.org/doc/html/rfc5480#section-2.2>
            when (publicKey.first()) {
                0x04u.toUByte() -> {}
                0x02u.toUByte() -> {}
                0x03u.toUByte() -> {}
                else -> {
                    return Result.Err<Unit, InvalidSignature>(InvalidSignature)
                }
            }
        }
        return UnparsedPublicKey.new(this.verificationAlg, publicKey).verify(message, signature).mapErr({ InvalidSignature })
    }

    public override fun fips(): Boolean = tryFipsMode().isOk()

    public companion object
}

/**
 * ML-DSA signatures using the [4, 4] matrix (security strength category 2).
 */
public val ML_DSA_44: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ML_DSA_44, signatureAlgId = ML_DSA_44, verificationAlg = io.github.kotlinmania.awslcrs.signature.ML_DSA_44)

/**
 * ML-DSA signatures using the [6, 5] matrix (security strength category 3).
 */
public val ML_DSA_65: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ML_DSA_65, signatureAlgId = ML_DSA_65, verificationAlg = io.github.kotlinmania.awslcrs.signature.ML_DSA_65)

/**
 * ML-DSA signatures using the [8. 7] matrix (security strength category 5).
 */
public val ML_DSA_87: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ML_DSA_87, signatureAlgId = ML_DSA_87, verificationAlg = io.github.kotlinmania.awslcrs.signature.ML_DSA_87)

/**
 * ECDSA signatures using the P-256 curve and SHA-256.
 */
public val ECDSA_P256_SHA256: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ECDSA_P256, signatureAlgId = ECDSA_SHA256, verificationAlg = ECDSA_P256_SHA256_ASN1)

/**
 * ECDSA signatures using the P-256 curve and SHA-384. Deprecated.
 */
public val ECDSA_P256_SHA384: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ECDSA_P256, signatureAlgId = ECDSA_SHA384, verificationAlg = ECDSA_P256_SHA384_ASN1)

/**
 * ECDSA signatures using the P-256 curve and SHA-512. Deprecated.
 */
public val ECDSA_P256_SHA512: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ECDSA_P256, signatureAlgId = ECDSA_SHA512, verificationAlg = ECDSA_P256_SHA512_ASN1)

/**
 * ECDSA signatures using the P-384 curve and SHA-256. Deprecated.
 */
public val ECDSA_P384_SHA256: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ECDSA_P384, signatureAlgId = ECDSA_SHA256, verificationAlg = ECDSA_P384_SHA256_ASN1)

/**
 * ECDSA signatures using the P-384 curve and SHA-384.
 */
public val ECDSA_P384_SHA384: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ECDSA_P384, signatureAlgId = ECDSA_SHA384, verificationAlg = ECDSA_P384_SHA384_ASN1)

/**
 * ECDSA signatures using the P-384 curve and SHA-512. Deprecated.
 */
public val ECDSA_P384_SHA512: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ECDSA_P384, signatureAlgId = ECDSA_SHA512, verificationAlg = ECDSA_P384_SHA512_ASN1)

/**
 * ECDSA signatures using the P-521 curve and SHA-256.
 */
public val ECDSA_P521_SHA256: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ECDSA_P521, signatureAlgId = ECDSA_SHA256, verificationAlg = ECDSA_P521_SHA256_ASN1)

/**
 * ECDSA signatures using the P-521 curve and SHA-384.
 */
public val ECDSA_P521_SHA384: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ECDSA_P521, signatureAlgId = ECDSA_SHA384, verificationAlg = ECDSA_P521_SHA384_ASN1)

/**
 * ECDSA signatures using the P-521 curve and SHA-512.
 */
public val ECDSA_P521_SHA512: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ECDSA_P521, signatureAlgId = ECDSA_SHA512, verificationAlg = ECDSA_P521_SHA512_ASN1)

/**
 * RSA PKCS#1 1.5 signatures using SHA-256 for keys of 2048-8192 bits.
 */
public val RSA_PKCS1_2048_8192_SHA256: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = RSA_ENCRYPTION, signatureAlgId = RSA_PKCS1_SHA256, verificationAlg = RSA_PKCS1_2048_8192_SHA256)

/**
 * RSA PKCS#1 1.5 signatures using SHA-384 for keys of 2048-8192 bits.
 */
public val RSA_PKCS1_2048_8192_SHA384: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = RSA_ENCRYPTION, signatureAlgId = RSA_PKCS1_SHA384, verificationAlg = RSA_PKCS1_2048_8192_SHA384)

/**
 * RSA PKCS#1 1.5 signatures using SHA-512 for keys of 2048-8192 bits.
 */
public val RSA_PKCS1_2048_8192_SHA512: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = RSA_ENCRYPTION, signatureAlgId = RSA_PKCS1_SHA512, verificationAlg = RSA_PKCS1_2048_8192_SHA512)

/**
 * RSA PKCS#1 1.5 signatures using SHA-256 for keys of 2048-8192 bits,
 * with illegally absent AlgorithmIdentifier parameters.
 *
 * RFC4055 says on sha256WithRSAEncryption and company:
 *
 * >   When any of these four object identifiers appears within an
 * >   AlgorithmIdentifier, the parameters MUST be NULL.  Implementations
 * >   MUST accept the parameters being absent as well as present.
 *
 * This algorithm covers the absent case, [RsaPkcs120488192Sha256] covers
 * the present case.
 */
public val RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = RSA_ENCRYPTION, signatureAlgId = AlgorithmIdentifier.fromSlice(Base64.decode("BgkqhkiG9w0BAQs=").map { it.toUByte() }), verificationAlg = RSA_PKCS1_2048_8192_SHA256)

/**
 * RSA PKCS#1 1.5 signatures using SHA-384 for keys of 2048-8192 bits,
 * with illegally absent AlgorithmIdentifier parameters.
 *
 * RFC4055 says on sha256WithRSAEncryption and company:
 *
 * >   When any of these four object identifiers appears within an
 * >   AlgorithmIdentifier, the parameters MUST be NULL.  Implementations
 * >   MUST accept the parameters being absent as well as present.
 *
 * This algorithm covers the absent case, [RsaPkcs120488192Sha384] covers
 * the present case.
 */
public val RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = RSA_ENCRYPTION, signatureAlgId = AlgorithmIdentifier.fromSlice(Base64.decode("BgkqhkiG9w0BAQw=").map { it.toUByte() }), verificationAlg = RSA_PKCS1_2048_8192_SHA384)

/**
 * RSA PKCS#1 1.5 signatures using SHA-512 for keys of 2048-8192 bits,
 * with illegally absent AlgorithmIdentifier parameters.
 *
 * RFC4055 says on sha256WithRSAEncryption and company:
 *
 * >   When any of these four object identifiers appears within an
 * >   AlgorithmIdentifier, the parameters MUST be NULL.  Implementations
 * >   MUST accept the parameters being absent as well as present.
 *
 * This algorithm covers the absent case, [RsaPkcs120488192Sha512] covers
 * the present case.
 */
public val RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = RSA_ENCRYPTION, signatureAlgId = AlgorithmIdentifier.fromSlice(Base64.decode("BgkqhkiG9w0BAQ0=").map { it.toUByte() }), verificationAlg = RSA_PKCS1_2048_8192_SHA512)

/**
 * RSA PKCS#1 1.5 signatures using SHA-384 for keys of 3072-8192 bits.
 */
public val RSA_PKCS1_3072_8192_SHA384: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = RSA_ENCRYPTION, signatureAlgId = RSA_PKCS1_SHA384, verificationAlg = RSA_PKCS1_3072_8192_SHA384)

/**
 * RSA PSS signatures using SHA-256 for keys of 2048-8192 bits and of
 * type rsaEncryption; see [RFC 4055 Section 1.2].
 *
 * [RFC 4055 Section 1.2]: https://tools.ietf.org/html/rfc4055#section-1.2
 */
public val RSA_PSS_2048_8192_SHA256_LEGACY_KEY: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = RSA_ENCRYPTION, signatureAlgId = RSA_PSS_SHA256, verificationAlg = RSA_PSS_2048_8192_SHA256)

/**
 * RSA PSS signatures using SHA-384 for keys of 2048-8192 bits and of
 * type rsaEncryption; see [RFC 4055 Section 1.2].
 *
 * [RFC 4055 Section 1.2]: https://tools.ietf.org/html/rfc4055#section-1.2
 */
public val RSA_PSS_2048_8192_SHA384_LEGACY_KEY: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = RSA_ENCRYPTION, signatureAlgId = RSA_PSS_SHA384, verificationAlg = RSA_PSS_2048_8192_SHA384)

/**
 * RSA PSS signatures using SHA-512 for keys of 2048-8192 bits and of
 * type rsaEncryption; see [RFC 4055 Section 1.2].
 *
 * [RFC 4055 Section 1.2]: https://tools.ietf.org/html/rfc4055#section-1.2
 */
public val RSA_PSS_2048_8192_SHA512_LEGACY_KEY: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = RSA_ENCRYPTION, signatureAlgId = RSA_PSS_SHA512, verificationAlg = RSA_PSS_2048_8192_SHA512)

/**
 * ED25519 signatures according to RFC 8410
 */
public val ED25519: SignatureVerificationAlgorithm = AwsLcRsAlgorithm(publicKeyAlgId = ED25519, signatureAlgId = ED25519, verificationAlg = io.github.kotlinmania.awslcrs.signature.ED25519)
