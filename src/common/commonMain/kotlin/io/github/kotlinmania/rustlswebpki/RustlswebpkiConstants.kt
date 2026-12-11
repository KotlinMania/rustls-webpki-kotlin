package io.github.kotlinmania.rustlswebpki

import io.github.kotlinmania.awslcrs.ECDSA_P256_SHA512
import io.github.kotlinmania.awslcrs.ECDSA_P384_SHA512
import io.github.kotlinmania.awslcrs.ECDSA_P521_SHA256
import io.github.kotlinmania.awslcrs.ECDSA_P521_SHA384
import io.github.kotlinmania.awslcrs.ECDSA_P521_SHA512
import io.github.kotlinmania.awslcrs.ML_DSA_44
import io.github.kotlinmania.awslcrs.ML_DSA_65
import io.github.kotlinmania.awslcrs.ML_DSA_87
import io.github.kotlinmania.ring.ECDSA_P256_SHA256
import io.github.kotlinmania.ring.ECDSA_P256_SHA384
import io.github.kotlinmania.ring.ECDSA_P384_SHA256
import io.github.kotlinmania.ring.ECDSA_P384_SHA384
import io.github.kotlinmania.ring.RSA_PKCS1_2048_8192_SHA256
import io.github.kotlinmania.ring.RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS
import io.github.kotlinmania.ring.RSA_PKCS1_2048_8192_SHA384
import io.github.kotlinmania.ring.RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS
import io.github.kotlinmania.ring.RSA_PKCS1_2048_8192_SHA512
import io.github.kotlinmania.ring.RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS
import io.github.kotlinmania.ring.RSA_PKCS1_3072_8192_SHA384
import io.github.kotlinmania.ring.RSA_PSS_2048_8192_SHA256_LEGACY_KEY
import io.github.kotlinmania.ring.RSA_PSS_2048_8192_SHA384_LEGACY_KEY
import io.github.kotlinmania.ring.RSA_PSS_2048_8192_SHA512_LEGACY_KEY
import io.github.kotlinmania.ring.ec.curve25519.ed25519.verification.ED25519
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm

/**
 * An array of all the verification algorithms exported by this crate.
 *
 * This will be empty if the crate is built without the `ring` and `aws - lc - rs` features.
 */
public val ALL_VERIFICATION_ALGS: List<SignatureVerificationAlgorithm> =
    listOf(
        ECDSA_P256_SHA256,
        ECDSA_P256_SHA384,
        ECDSA_P384_SHA256,
        ECDSA_P384_SHA384,
        ED25519,
        RSA_PKCS1_2048_8192_SHA256,
        RSA_PKCS1_2048_8192_SHA384,
        RSA_PKCS1_2048_8192_SHA512,
        RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        RSA_PKCS1_3072_8192_SHA384,
        RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        io.github.kotlinmania.awslcrs.ECDSA_P256_SHA256,
        io.github.kotlinmania.awslcrs.ECDSA_P256_SHA384,
        ECDSA_P256_SHA512,
        io.github.kotlinmania.awslcrs.ECDSA_P384_SHA256,
        io.github.kotlinmania.awslcrs.ECDSA_P384_SHA384,
        ECDSA_P384_SHA512,
        ECDSA_P521_SHA256,
        ECDSA_P521_SHA384,
        ECDSA_P521_SHA512,
        io.github.kotlinmania.awslcrs.ED25519,
        io.github.kotlinmania.awslcrs.RSA_PKCS1_2048_8192_SHA256,
        io.github.kotlinmania.awslcrs.RSA_PKCS1_2048_8192_SHA384,
        io.github.kotlinmania.awslcrs.RSA_PKCS1_2048_8192_SHA512,
        io.github.kotlinmania.awslcrs.RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
        io.github.kotlinmania.awslcrs.RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
        io.github.kotlinmania.awslcrs.RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        io.github.kotlinmania.awslcrs.RSA_PKCS1_3072_8192_SHA384,
        io.github.kotlinmania.awslcrs.RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        io.github.kotlinmania.awslcrs.RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        io.github.kotlinmania.awslcrs.RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        ML_DSA_44,
        ML_DSA_65,
        ML_DSA_87,
    )
