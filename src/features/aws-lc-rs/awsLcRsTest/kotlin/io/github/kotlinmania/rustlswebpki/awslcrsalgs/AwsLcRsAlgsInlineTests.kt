// port-lint: tests aws_lc_rs_algs.rs
package io.github.kotlinmania.rustlswebpki.awslcrsalgs

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.error.UnsupportedSignatureAlgorithmContext
import io.github.kotlinmania.rustlswebpki.error.UnsupportedSignatureAlgorithmForPublicKeyContext

public val SUPPORTED_ALGORITHMS_IN_TESTS: List<io.github.kotlinmania.rustlswebpki.SignatureVerificationAlgorithm> =
    listOf(
        ECDSA_P256_SHA256,
        ECDSA_P384_SHA384,
        ECDSA_P521_SHA256,
        ECDSA_P521_SHA384,
        ECDSA_P521_SHA512,
        ED25519,
        RSA_PKCS1_2048_8192_SHA256,
        RSA_PKCS1_2048_8192_SHA384,
        RSA_PKCS1_2048_8192_SHA512,
        RSA_PKCS1_3072_8192_SHA384,
        RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
        RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        ECDSA_P256_SHA384,
        ECDSA_P384_SHA256,
        ML_DSA_44,
        ML_DSA_65,
        ML_DSA_87,
    )

public val OK_IF_POINT_COMPRESSION_SUPPORTED: Result<Unit, Error> = Result.Ok<Unit, Error>(Unit)

internal fun maybeRsa(): Result<Unit, Error> = Result.Ok<Unit, Error>(Unit)

internal fun unsupportedForRsa(sigAlgId: List<UByte>, publicKeyAlgId: List<UByte>): Error = Error.UnsupportedSignatureAlgorithmForPublicKeyContext(UnsupportedSignatureAlgorithmForPublicKeyContext())

internal fun invalidRsaSignature(): Error = Error.InvalidSignatureForPublicKey

internal fun unsupportedForEcdsa(sigAlgId: List<UByte>, publicKeyAlgId: List<UByte>): Error = Error.UnsupportedSignatureAlgorithmForPublicKeyContext(UnsupportedSignatureAlgorithmForPublicKeyContext())

internal fun unsupported(sigAlgId: List<UByte>): Error = Error.UnsupportedSignatureAlgorithmContext(UnsupportedSignatureAlgorithmContext())
