// port-lint: tests ring_algs.rs
package io.github.kotlinmania.rustlswebpki.ringalgs

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlswebpki.RSA_PKCS1_2048_8192_SHA256
import io.github.kotlinmania.rustlswebpki.RSA_PKCS1_2048_8192_SHA384
import io.github.kotlinmania.rustlswebpki.RSA_PKCS1_2048_8192_SHA512
import io.github.kotlinmania.rustlswebpki.RSA_PKCS1_3072_8192_SHA384
import io.github.kotlinmania.rustlswebpki.RSA_PSS_2048_8192_SHA256_LEGACY_KEY
import io.github.kotlinmania.rustlswebpki.RSA_PSS_2048_8192_SHA384_LEGACY_KEY
import io.github.kotlinmania.rustlswebpki.RSA_PSS_2048_8192_SHA512_LEGACY_KEY
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.error.UnsupportedSignatureAlgorithmContext

public val SUPPORTED_ALGORITHMS_IN_TESTS: List<io.github.kotlinmania.rustlswebpki.SignatureVerificationAlgorithm> =
    listOf(
        ECDSA_P256_SHA256,
        ECDSA_P384_SHA384,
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
    )

public val OK_IF_POINT_COMPRESSION_SUPPORTED: Result<Unit, Error> = Result.Err<Unit, Error>(Error.InvalidSignatureForPublicKey)

internal fun maybeRsa(): Result<Unit, Error> = Result.Err<Unit, Error>(unsupported(listOf()))

internal fun unsupportedForRsa(sigAlgId: List<UByte>, publicKeyAlgId: List<UByte>): Error = unsupported(sigAlgId)

internal fun invalidRsaSignature(): Error = unsupported(listOf())

internal fun unsupportedForEcdsa(sigAlgId: List<UByte>, publicKeyAlgId: List<UByte>): Error = unsupported(sigAlgId)

internal fun unsupported(sigAlgId: List<UByte>): Error = Error.UnsupportedSignatureAlgorithmContext(UnsupportedSignatureAlgorithmContext())
