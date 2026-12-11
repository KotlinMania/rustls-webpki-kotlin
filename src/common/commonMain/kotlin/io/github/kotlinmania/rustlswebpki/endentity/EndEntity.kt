// port-lint: source end_entity.rs
package io.github.kotlinmania.rustlswebpki.endentity

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import io.github.kotlinmania.rustlspkitypes.TrustAnchor
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.rustlspkitypes.servername.ServerName
import io.github.kotlinmania.rustlswebpki.cert.Cert
import io.github.kotlinmania.rustlswebpki.crl.RevocationOptions
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.sct.LogIdAndTimestamp
import io.github.kotlinmania.rustlswebpki.sct.SctParser
import io.github.kotlinmania.rustlswebpki.subjectname.dnsname.verifyDnsNames
import io.github.kotlinmania.rustlswebpki.subjectname.ipaddress.verifyIpAddressNames
import io.github.kotlinmania.rustlswebpki.verifycert.ChainOptions
import io.github.kotlinmania.rustlswebpki.verifycert.DISTRUSTED_SPKIS
import io.github.kotlinmania.rustlswebpki.verifycert.ExtendedKeyUsageValidator
import io.github.kotlinmania.rustlswebpki.verifycert.VerifiedPath
import io.github.kotlinmania.rustlswebpki.verifycert.buildChain
import io.github.kotlinmania.untrusted.Input

/**
 * An end-entity certificate.
 *
 * Server certificate processing in a TLS connection consists of several
 * steps. All of these steps are necessary:
 *
 * * [EndEntityCert.verifyForUsage]: Verify that the peer's certificate
 *   is valid for the current usage scenario. For server authentication, use
 *   [KeyUsage.serverAuth].
 * * [EndEntityCert.verifyIsValidForSubjectName]: Verify that the server's
 *   certificate is valid for the host or IP address that is being connected to.
 * * [EndEntityCert.verifySignature]: Verify that the signature of server's
 *   `ServerKeyExchange` message is valid for the server's certificate.
 *
 * Client certificate processing in a TLS connection consists of analogous
 * steps. All of these steps are necessary:
 *
 * * [EndEntityCert.verifyForUsage]: Verify that the peer's certificate
 *   is valid for the current usage scenario. For client authentication, use
 *   [KeyUsage.clientAuth].
 * * [EndEntityCert.verifySignature]: Verify that the signature of client's
 *   `CertificateVerify` message is valid using the public key from the
 *   client's certificate.
 *
 * Although it would be less error-prone to combine all these steps into a
 * single function call, some significant optimizations are possible if the
 * three steps are processed separately (in parallel). It does not matter much
 * which order the steps are done in, but **all of these steps must completed
 * before application data is sent and before received application data is
 * processed**. The [TryFrom] conversion from `CertificateDer<>` is an
 * inexpensive operation and is deterministic, so if these tasks are done in
 * multiple threads, it is probably best to just create multiple [EndEntityCert]
 * instances for the same DER-encoded ASN.1 certificate bytes.
 */
public open class EndEntityCert(
    public var inner: Cert,
) {
    /**
     * Verifies that the end-entity certificate is valid for use against the
     * specified Extended Key Usage (EKU).
     *
     * * `supportedSigAlgs` is the list of signature algorithms that are
     *   trusted for use in certificate signatures; the end-entity certificate's
     *   public key is not validated against this list.
     * * `trustAnchors` is the list of root CAs to trust in the built path.
     * * `intermediateCerts` is the sequence of intermediate certificates that
     *   a peer sent for the purpose of path building.
     * * `time` is the time for which the validation is effective (usually the
     *   current time).
     * * `usage` is the intended usage of the certificate, indicating what kind
     *   of usage we're verifying the certificate for. The default [ExtendedKeyUsageValidator]
     *   implementation is [`KeyUsage`](KeyUsage).
     * * `crls` is the list of certificate revocation lists to check
     *   the certificate against.
     * * `verifyPath` is an optional verification function for path candidates.
     *
     * If successful, yields a `VerifiedPath` type that can be used to inspect a verified chain
     * of certificates that leads from the `endEntity` to one of the `self.trustAnchors`.
     *
     * `verifyPath` will only be called for potentially verified paths, that is, paths that
     * have been verified up to the trust anchor. As such, `verifyPath()` cannot be used to
     * verify a path that doesn't satisfy the constraints listed above; it can only be used to
     * reject a path that does satisfy the aforementioned constraints. If `verifyPath` returns
     * an error, path building will continue in order to try other options.
     */
    public open fun verifyForUsage(supportedSigAlgs: List<SignatureVerificationAlgorithm>, trustAnchors: List<TrustAnchor>, intermediateCerts: List<CertificateDer>, time: UnixTime, usage: ExtendedKeyUsageValidator, revocation: RevocationOptions?, verifyPath: (VerifiedPath) -> Result<Unit, Error>?): Result<VerifiedPath, Error> = ChainOptions(eku = usage, supportedSigAlgs = supportedSigAlgs, trustAnchors = trustAnchors, intermediateCerts = intermediateCerts, revocation = revocation, distrustedSpkis = DISTRUSTED_SPKIS).buildChain(this, time, verifyPath)

    /**
     * Verifies that the certificate is valid for the given Subject Name.
     */
    public open fun verifyIsValidForSubjectName(serverName: ServerName): Result<Unit, Error> =
        when (serverName) {
            is ServerName.DnsName -> {
                val (dnsName) = serverName
                verifyDnsNames(dnsName, this.inner)
            }
            // IP addresses are not compared against the subject field;
            // only against Subject Alternative Names.
            is ServerName.IpAddress -> {
                val (ipAddress) = serverName
                verifyIpAddressNames(ipAddress, this.inner)
            }
            else -> Result.Err<Unit, Error>(Error.UnsupportedNameType)
        }

    /**
     * Verifies the signature `signature` of message `msg` using the
     * certificate's public key.
     *
     * `signatureAlg` is the algorithm to use to
     * verify the signature; the certificate's public key is verified to be
     * compatible with this algorithm.
     *
     * For TLS 1.2, `signature` corresponds to TLS's
     * `DigitallySigned.signature` and `signatureAlg` corresponds to TLS's
     * `DigitallySigned.algorithm` of TLS type `SignatureAndHashAlgorithm`. In
     * TLS 1.2 a single `SignatureAndHashAlgorithm` may map to multiple
     * `SignatureVerificationAlgorithm`s. For example, a TLS 1.2
     * `SignatureAndHashAlgorithm` of (ECDSA, SHA-256) may map to any or all
     * of (`ECDSA_P256_SHA256`, `ECDSA_P384_SHA256`), depending on how the TLS
     * implementation is configured.
     *
     * For current TLS 1.3 drafts, `signatureAlg` corresponds to TLS's
     * `algorithm` fields of type `SignatureScheme`. There is (currently) a
     * one-to-one correspondence between TLS 1.3's `SignatureScheme` and
     * `SignatureVerificationAlgorithm`.
     */
    public open fun verifySignature(signatureAlg: SignatureVerificationAlgorithm, msg: List<UByte>, signature: List<UByte>): Result<Unit, Error> = io.github.kotlinmania.rustlswebpki.signeddata.verifySignature(signatureAlg, this.inner.spki, Input.from(msg), Input.from(signature))

    /**
     * Returns the CT logs that contributed to the SCTs included in the certificate.
     *
     * Note this method does not verify the SCTs themselves.
     *
     * If the certificate does not contain an SCT extension, this method returns an empty
     * iterator.
     */
    public open fun sctLogTimestamps(): Result<Iterator<Result<LogIdAndTimestamp, io.github.kotlinmania.rustlswebpki.sct.Error>>, io.github.kotlinmania.rustlswebpki.sct.Error> {
        return Result.Ok<Iterator<Result<LogIdAndTimestamp, io.github.kotlinmania.rustlswebpki.sct.Error>>, io.github.kotlinmania.rustlswebpki.sct.Error>(when (val tryResult = SctParser.new(this.scts)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Iterator<Result<LogIdAndTimestamp, io.github.kotlinmania.rustlswebpki.sct.Error>>, io.github.kotlinmania.rustlswebpki.sct.Error>(tryResult.errValue()) }.map({ sct -> sct.map({ sct1 -> sct1.logIdAndTimestamp() }) }))
    }

    public open fun deref(): Cert = this.inner

    public companion object {
        /**
         * Parse the ASN.1 DER-encoded X.509 encoding of the certificate
         * `certDer`.
         */
        public fun tryFrom(cert: CertificateDer): Result<EndEntityCert, Error> {
            return Result.Ok<EndEntityCert, Error>(EndEntityCert(inner = when (val tryResult = Cert.fromDer(Input.from(cert.asRef()))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<EndEntityCert, Error>(tryResult.errValue()) }))
        }
    }
}
