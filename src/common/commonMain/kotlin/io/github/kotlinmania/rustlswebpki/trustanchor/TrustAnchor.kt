// port-lint: source trust_anchor.rs
package io.github.kotlinmania.rustlswebpki.trustanchor

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.SubjectPublicKeyInfoDer
import io.github.kotlinmania.rustlspkitypes.TrustAnchor
import io.github.kotlinmania.rustlswebpki.cert.Cert
import io.github.kotlinmania.rustlswebpki.cert.lenientCertificateSerialNumber
import io.github.kotlinmania.rustlswebpki.der.Tag
import io.github.kotlinmania.rustlswebpki.der.asn1Wrap
import io.github.kotlinmania.rustlswebpki.der.expectTag
import io.github.kotlinmania.rustlswebpki.der.nested
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

/**
 * Interprets the given pre-validated DER-encoded certificate as a `TrustAnchor`.
 *
 * This function extracts the components of a trust anchor (see [RFC 5280 6.1.1]) from
 * an X.509 certificate obtained from a source trusted to have appropriately validated
 * the subject name, public key, and name constraints in the certificate, for example your
 * operating system's trust store.
 *
 * No additional checks on the content of the certificate, including whether it is self-signed,
 * or has a basic constraints extension indicating the `cA` boolean is true, will be performed.
 * [RFC 5280 6.2] notes:
 * > Implementations that use self-signed certificates to specify trust
 * > anchor information are free to process or ignore such information.
 *
 * This function is intended for users constructing `TrustAnchor`s from existing trust stores
 * that express trust anchors as X.509 certificates. It should **not** be used to treat an
 * end-entity certificate as a `TrustAnchor` in an effort to validate the same end-entity
 * certificate during path building. Webpki has no support for self-signed certificates.
 *
 * [RFC 5280 6.1.1]: <https://datatracker.ietf.org/doc/html/rfc5280#section-6.1.1>
 * [RFC 5280 6.2]: <https://www.rfc-editor.org/rfc/rfc5280#section-6.2>
 */
public fun anchorFromTrustedCert(cert: CertificateDer): Result<TrustAnchor, Error> {
    val certDer = Input.from(cert.asRef())
    // v1 certificates will result in `Error.BadDer` because `parseCert` will
    // expect a version field that isn't there. In that case, try to parse the
    // certificate using a special parser for v1 certificates. Notably, that
    // parser doesn't allow extensions, so there's no need to worry about
    // embedded name constraints in a v1 certificate.
    return run {
        val matchVal = Cert.forTrustAnchor(certDer)
        when {
            matchVal is Result.Ok -> {
                val cert1 = matchVal.okValue()
                Result.Ok<TrustAnchor, Error>(TrustAnchor.from(cert1))
            }
            matchVal is Result.Err && matchVal.errValue() == Error.UnsupportedCertVersion -> {
                extractTrustAnchorFromV1CertDer(certDer).or(Result.Err<TrustAnchor, Error>(Error.BadDer))
            }
            matchVal is Result.Err -> {
                val err = matchVal.errValue()
                Result.Err<TrustAnchor, Error>(err)
            }
            else -> error("unreachable")
        }
    }
}

/**
 * Reconstitutes the given trust anchor's SubjectPublicKeyInfo.
 */
public fun spkiForAnchor(anchor: TrustAnchor): SubjectPublicKeyInfoDer = asn1Wrap(Tag.Sequence, anchor.subjectPublicKeyInfo).into()

/**
 * Parses a v1 certificate directly into a TrustAnchor.
 */
internal fun extractTrustAnchorFromV1CertDer(certDer: Input): Result<TrustAnchor, Error> {
    // X.509 Certificate: https://tools.ietf.org/html/rfc5280#section-4.1.
    return certDer.readAll(Error.BadDer, { certDer1 ->
        nested(certDer1, Tag.Sequence, Error.TrailingData(DerTypeId.TrustAnchorV1), closure@{ certDer2 ->
            val anchor =
                nested(certDer2, Tag.Sequence, Error.TrailingData(DerTypeId.TrustAnchorV1TbsCertificate), closure1@{ tbs ->
                    // The version number field does not appear in v1 certificates.
                    when (val tryResult = lenientCertificateSerialNumber(tbs)) {
                        is Result.Ok<*, *> -> tryResult.okValue()
                        is Result.Err<*, *> -> return@closure1 Result.Err<R, Error>(tryResult.errValue())
                    }
                    when (val tryResult = skip(tbs, Tag.Sequence)) {
                        is Result.Ok<*, *> -> tryResult.okValue()
                        is Result.Err<*, *> -> return@closure1 Result.Err<R, Error>(tryResult.errValue())
                    }
                    // signature.
                    when (val tryResult = skip(tbs, Tag.Sequence)) {
                        is Result.Ok<*, *> -> tryResult.okValue()
                        is Result.Err<*, *> -> return@closure1 Result.Err<R, Error>(tryResult.errValue())
                    }
                    // issuer.
                    when (val tryResult = skip(tbs, Tag.Sequence)) {
                        is Result.Ok<*, *> -> tryResult.okValue()
                        is Result.Err<*, *> -> return@closure1 Result.Err<R, Error>(tryResult.errValue())
                    }
                    // validity.
                    val subject = when (val tryResult = expectTag(tbs, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure1 Result.Err<R, Error>(tryResult.errValue()) }
                    val spki = when (val tryResult = expectTag(tbs, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure1 Result.Err<R, Error>(tryResult.errValue()) }
                    Result.Ok<R, Error>(TrustAnchor(subject = subject.asSliceLessSafe().into(), subjectPublicKeyInfo = spki.asSliceLessSafe().into(), nameConstraints = null))
                })
            // read and discard signatureAlgorithm + signature
            when (val tryResult = skip(certDer2, Tag.Sequence)) {
                is Result.Ok<*, *> -> tryResult.okValue()
                is Result.Err<*, *> -> return@closure Result.Err<R, Error>(tryResult.errValue())
            }
            when (val tryResult = skip(certDer2, Tag.BitString)) {
                is Result.Ok<*, *> -> tryResult.okValue()
                is Result.Err<*, *> -> return@closure Result.Err<R, Error>(tryResult.errValue())
            }
            anchor
        })
    })
}

public fun fromTrustAnchor(cert: Cert): TrustAnchor = TrustAnchor(subject = cert.subject.asSliceLessSafe().into(), subjectPublicKeyInfo = cert.spki.asSliceLessSafe().into(), nameConstraints = cert.nameConstraints?.let({ nc -> nc.asSliceLessSafe().into() }))

internal fun skip(input: Reader, tag: Tag): Result<Unit, Error> = expectTag(input, tag).map({ Unit })
