package io.github.kotlinmania.rustlswebpki.common

import io.github.kotlinmania.rcgen.signalgo.PKCS_ECDSA_P256_SHA256
import io.github.kotlinmania.rcgen.signalgo.SignatureAlgorithm

/**
 * Signature algorithm used by certificates and parameters generated using the test utils helpers.
 */
public val RCGEN_SIGNATURE_ALG: SignatureAlgorithm = PKCS_ECDSA_P256_SHA256
