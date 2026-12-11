// port-lint: tests tests/tls_server_certs.rs
package io.github.kotlinmania.rustlswebpki.tests.tlsservercerts.common

import io.github.kotlinmania.rcgen.CertifiedIssuer
import io.github.kotlinmania.rcgen.CertifiedKey
import io.github.kotlinmania.rcgen.DnValue
import io.github.kotlinmania.rcgen.Issuer
import io.github.kotlinmania.rcgen.KeyUsagePurpose
import io.github.kotlinmania.rcgen.certificate.BasicConstraints
import io.github.kotlinmania.rcgen.certificate.CertificateParams
import io.github.kotlinmania.rcgen.certificate.DnType
import io.github.kotlinmania.rcgen.certificate.ExtendedKeyUsagePurpose
import io.github.kotlinmania.rcgen.certificate.IsCa
import io.github.kotlinmania.rcgen.keypair.KeyPair
import io.github.kotlinmania.rcgen.keypair.SigningKey
import io.github.kotlinmania.rcgen.signalgo.PKCS_ECDSA_P256_SHA256
import io.github.kotlinmania.rcgen.signalgo.SignatureAlgorithm
import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.string.RustAllocString
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.alloc.vec.new
import io.github.kotlinmania.rustlang.core.error.Error as StdError
import io.github.kotlinmania.rustlang.core.mem.NativeHandleTypeLayout
import io.github.kotlinmania.rustlang.core.result.Result

public fun makeEndEntity(ekus: Vec<ExtendedKeyUsagePurpose, Global>, orgName: DnValue, issuer: Issuer<SigningKey>): Result<CertifiedKey<KeyPair>, StdError> {
    val signingKey = when (val tryResult = KeyPair.generateFor(RCGEN_SIGNATURE_ALG)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertifiedKey<KeyPair>, StdError>(tryResult.errValue()) }
    return Result.Ok<CertifiedKey<KeyPair>, StdError>(CertifiedKey(cert = when (val tryResult = when (val tryResult = endEntityParams(Vec.from(listOf("example.com")), orgName, ekus)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertifiedKey<KeyPair>, StdError>(tryResult.errValue()) }.signedBy(signingKey, issuer)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertifiedKey<KeyPair>, StdError>(tryResult.errValue()) }, signingKey = signingKey))
}

public fun makeIssuer(orgName: RustAllocString): Result<CertifiedIssuer<KeyPair>, StdError> {
    val params = when (val tryResult = issuerParams(orgName)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertifiedIssuer<KeyPair>, StdError>(tryResult.errValue()) }
    val signingKey = when (val tryResult = KeyPair.generateFor(RCGEN_SIGNATURE_ALG)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertifiedIssuer<KeyPair>, StdError>(tryResult.errValue()) }
    return Result.Ok<CertifiedIssuer<KeyPair>, StdError>(when (val tryResult = CertifiedIssuer.selfSigned(params, signingKey)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertifiedIssuer<KeyPair>, StdError>(tryResult.errValue()) })
}

/**
 * Populate a [CertificateParams] that describes an unconstrained issuer certificate.
 *
 * The given `orgName` is used as the organization distinguished subject name.
 */
public fun issuerParams(orgName: DnValue): Result<CertificateParams, StdError> {
    var caParams = when (val tryResult = CertificateParams.new(Vec.new())) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateParams, StdError>(tryResult.errValue()) }
    caParams.distinguishedName.push(DnType.OrganizationName, orgName)
    caParams.isCa = IsCa.Ca(BasicConstraints.Unconstrained)
    caParams.keyUsages = Vec.from(listOf(KeyUsagePurpose.KeyCertSign), NativeHandleTypeLayout<KeyUsagePurpose>())
    return Result.Ok<CertificateParams, StdError>(caParams)
}

public fun endEntityParams(subjectAltNames: Vec<RustAllocString, Global>, orgName: DnValue, ekus: Vec<ExtendedKeyUsagePurpose, Global>): Result<CertificateParams, StdError> {
    var eeParams = when (val tryResult = CertificateParams.new(subjectAltNames)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<CertificateParams, StdError>(tryResult.errValue()) }
    eeParams.isCa = IsCa.ExplicitNoCa
    eeParams.extendedKeyUsages = ekus
    eeParams.distinguishedName.push(DnType.OrganizationName, orgName)
    return Result.Ok<CertificateParams, StdError>(eeParams)
}

/**
 * Signature algorithm used by certificates and parameters generated using the test utils helpers.
 */
public val RCGEN_SIGNATURE_ALG: SignatureAlgorithm = PKCS_ECDSA_P256_SHA256
