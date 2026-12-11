// port-lint: tests tests/client_auth.rs
package io.github.kotlinmania.rustlswebpki.clientauth

import io.github.kotlinmania.rcgen.certificate.Certificate
import io.github.kotlinmania.rcgen.certificate.ExtendedKeyUsagePurpose
import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.string.RustAllocString
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.alloc.vec.new
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.mem.NativeHandleTypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.time.Duration
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.rustlswebpki.ALL_VERIFICATION_ALGS
import io.github.kotlinmania.rustlswebpki.clientauth.common.makeEndEntity
import io.github.kotlinmania.rustlswebpki.clientauth.common.makeIssuer
import io.github.kotlinmania.rustlswebpki.endentity.EndEntityCert
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.trustanchor.anchorFromTrustedCert
import io.github.kotlinmania.rustlswebpki.verifycert.KeyUsage
import io.github.kotlinmania.rustlswebpki.verifycert.RequiredEkuNotFoundContext
import io.github.kotlinmania.rustlang.core.error.Error as StdError

internal fun checkCert(ee: List<UByte>, ca: CertificateDer): Result<Unit, Error> {
    val anchors = listOf(anchorFromTrustedCert(ca).unwrap())
    val time = UnixTime.sinceUnixEpoch(Duration.fromSecs(0x1fedf00duL))
    val ee1 = CertificateDer.from(ee)
    val cert = EndEntityCert.tryFrom(ee1).unwrap()
    return cert.verifyForUsage(ALL_VERIFICATION_ALGS, anchors, listOf(), time, KeyUsage.clientAuth(), null, null).map({ Unit })
}

internal fun testCerts(ekus: Vec<ExtendedKeyUsagePurpose, Global>, name: String): Result<Pair<Certificate, CertificateDer>, StdError> {
    val issuer = when (val tryResult = makeIssuer(name)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<Certificate, CertificateDer>, StdError>(tryResult.errValue()) }
    val endEntity = when (val tryResult = makeEndEntity(ekus, name, issuer)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<Certificate, CertificateDer>, StdError>(tryResult.errValue()) }
    return Result.Ok<Pair<Certificate, CertificateDer>, StdError>(Pair(endEntity.cert, issuer.asRef().der().clone()))
}

public class ClientAuthTests {
    @kotlin.test.Test
    public fun certWithNoEkuAcceptedForClientAuth() {
        val (ee, ca) = testCerts(Vec.new(), "cert_with_no_eku_accepted_for_client_auth").unwrap()
        check((checkCert(ee.der(), ca)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun certWithClientauthEkuAcceptedForClientAuth() {
        val (ee, ca) = testCerts(Vec.from(listOf(ExtendedKeyUsagePurpose.ClientAuth), NativeHandleTypeLayout<ExtendedKeyUsagePurpose>()), "cert_with_clientauth_eku_accepted_for_client_auth").unwrap()
        check((checkCert(ee.der(), ca)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun certWithBothEkusAcceptedForClientAuth() {
        val (ee, ca) = testCerts(Vec.from(listOf(ExtendedKeyUsagePurpose.ClientAuth, ExtendedKeyUsagePurpose.ServerAuth), NativeHandleTypeLayout<ExtendedKeyUsagePurpose>()), "cert_with_both_ekus_accepted_for_client_auth").unwrap()
        check((checkCert(ee.der(), ca)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun certWithServerauthEkuRejectedForClientAuth() {
        val (ee, ca) = testCerts(Vec.from(listOf(ExtendedKeyUsagePurpose.ServerAuth), NativeHandleTypeLayout<ExtendedKeyUsagePurpose>()), "cert_with_serverauth_eku_rejected_for_client_auth").unwrap()
        val err = checkCert(ee.der(), ca).unwrapErr()
        check(err == Error.RequiredEkuNotFoundContext(RequiredEkuNotFoundContext(required = KeyUsage.clientAuth(), present = Vec.from(listOf(Vec.from(listOf(1, 3, 6, 1, 5, 5, 7, 3, 1)))))))
        check(RustAllocString.from("$err") == "RequiredEkuNotFoundContext(RequiredEkuNotFoundContext { required: KeyPurposeId(1.3.6.1.5.5.7.3.2), present: [KeyPurposeId(1.3.6.1.5.5.7.3.1)] })")
    }
}
