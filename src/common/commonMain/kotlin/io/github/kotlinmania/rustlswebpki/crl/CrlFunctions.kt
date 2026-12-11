package io.github.kotlinmania.rustlswebpki.crl

import io.github.kotlinmania.rustlswebpki.error.Error

// When verifying CRL signed data we want to disambiguate the context of possible errors by mapping
// them to CRL specific variants that a consumer can use to tell the issue was with the CRL's
// signature, not a certificate.
internal fun crlSignatureErr(err: Error): Error =
    when (err) {
        Error.UnsupportedSignatureAlgorithm -> Error.UnsupportedCrlSignatureAlgorithm
        is Error.UnsupportedSignatureAlgorithmContext -> {
            val (cx) = err
            Error.UnsupportedCrlSignatureAlgorithmContext(cx)
        }
        Error.UnsupportedSignatureAlgorithmForPublicKey -> {
            Error.UnsupportedCrlSignatureAlgorithmForPublicKey
        }
        is Error.UnsupportedSignatureAlgorithmForPublicKeyContext -> {
            val (cx1) = err
            Error.UnsupportedCrlSignatureAlgorithmForPublicKeyContext(cx1)
        }
        Error.InvalidSignatureForPublicKey -> Error.InvalidCrlSignatureForPublicKey
        else -> err
    }
