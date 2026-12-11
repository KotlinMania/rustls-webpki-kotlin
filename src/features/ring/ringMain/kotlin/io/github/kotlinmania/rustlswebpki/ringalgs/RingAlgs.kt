// port-lint: source ring_algs.rs
package io.github.kotlinmania.rustlswebpki.ringalgs

import io.github.kotlinmania.ring.agreement.UnparsedPublicKey
import io.github.kotlinmania.ring.ec.suiteb.ecdsa.verification.ECDSA_P256_SHA256_ASN1
import io.github.kotlinmania.ring.ec.suiteb.ecdsa.verification.ECDSA_P256_SHA384_ASN1
import io.github.kotlinmania.ring.ec.suiteb.ecdsa.verification.ECDSA_P384_SHA256_ASN1
import io.github.kotlinmania.ring.ec.suiteb.ecdsa.verification.ECDSA_P384_SHA384_ASN1
import io.github.kotlinmania.ring.signature.VerificationAlgorithm
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlspkitypes.InvalidSignature
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import io.github.kotlinmania.rustlspkitypes.algid.AlgorithmIdentifier
import io.github.kotlinmania.rustlspkitypes.algid.ECDSA_P256
import io.github.kotlinmania.rustlspkitypes.algid.ECDSA_P384
import io.github.kotlinmania.rustlspkitypes.algid.ECDSA_SHA256
import io.github.kotlinmania.rustlspkitypes.algid.ECDSA_SHA384
import io.github.kotlinmania.rustlspkitypes.algid.ED25519

/**
 * A `SignatureVerificationAlgorithm` implemented using *ring*.
 */
public open class RingAlgorithm(
    internal var publicKeyAlgId: AlgorithmIdentifier,
    internal var signatureAlgId: AlgorithmIdentifier,
    public var verificationAlg: VerificationAlgorithm,
) : SignatureVerificationAlgorithm {
    override fun toString(): String = "RingAlgorithm(publicKeyAlgId=$publicKeyAlgId, signatureAlgId=$signatureAlgId, verificationAlg=$verificationAlg)"

    public open fun publicKeyAlgId(): AlgorithmIdentifier = this.publicKeyAlgId

    public open fun signatureAlgId(): AlgorithmIdentifier = this.signatureAlgId

    public override fun verifySignature(publicKey: List<UByte>, message: List<UByte>, signature: List<UByte>): Result<Unit, InvalidSignature> = UnparsedPublicKey.new(this.verificationAlg, publicKey).verify(message, signature).mapErr({ InvalidSignature })

    public companion object
}

/**
 * ECDSA signatures using the P-256 curve and SHA-256.
 */
public val ECDSA_P256_SHA256: SignatureVerificationAlgorithm = RingAlgorithm(publicKeyAlgId = ECDSA_P256, signatureAlgId = ECDSA_SHA256, verificationAlg = ECDSA_P256_SHA256_ASN1)

/**
 * ECDSA signatures using the P-256 curve and SHA-384. Deprecated.
 */
public val ECDSA_P256_SHA384: SignatureVerificationAlgorithm = RingAlgorithm(publicKeyAlgId = ECDSA_P256, signatureAlgId = ECDSA_SHA384, verificationAlg = ECDSA_P256_SHA384_ASN1)

/**
 * ECDSA signatures using the P-384 curve and SHA-256. Deprecated.
 */
public val ECDSA_P384_SHA256: SignatureVerificationAlgorithm = RingAlgorithm(publicKeyAlgId = ECDSA_P384, signatureAlgId = ECDSA_SHA256, verificationAlg = ECDSA_P384_SHA256_ASN1)

/**
 * ECDSA signatures using the P-384 curve and SHA-384.
 */
public val ECDSA_P384_SHA384: SignatureVerificationAlgorithm = RingAlgorithm(publicKeyAlgId = ECDSA_P384, signatureAlgId = ECDSA_SHA384, verificationAlg = ECDSA_P384_SHA384_ASN1)

/**
 * ED25519 signatures according to RFC 8410
 */
public val ED25519: SignatureVerificationAlgorithm = RingAlgorithm(publicKeyAlgId = ED25519, signatureAlgId = ED25519, verificationAlg = io.github.kotlinmania.ring.ec.curve25519.ed25519.verification.ED25519)
