// port-lint: tests end_entity.rs
package io.github.kotlinmania.rustlswebpki.endentity

import io.github.kotlinmania.rcgen.DnValue
import io.github.kotlinmania.rcgen.certificate.DnType
import io.github.kotlinmania.rcgen.keypair.KeyPair
import io.github.kotlinmania.rcgen.string.PrintableString
import io.github.kotlinmania.rustlang.alloc.string.RustAllocString
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlswebpki.testutils.RCGEN_SIGNATURE_ALG
import io.github.kotlinmania.rustlswebpki.testutils.endEntityParams
import io.github.kotlinmania.rustlswebpki.testutils.makeIssuer
import kotlin.io.encoding.Base64

internal fun expectDnsName(der: CertificateDer, name: String) {
    val cert = EndEntityCert.tryFrom(der).expect("should parse end entity certificate correctly")
    val names = cert.deref().validDnsNames()
    check(if (names.hasNext()) names.next() else null == name)
    check(if (names.hasNext()) names.next() else null == null)
}

public class EndEntityAllocInlineTests {
    // This test reproduces https://github.com/rustls/webpki/issues/167 --- an
    // end-entity cert where the common name is a `PrintableString` rather than
    // a `UTF8String` cannot iterate over its subject alternative names.
    @kotlin.test.Test
    public fun printableStringCommonName() {
        val DNS_NAME: String = "test.example.com"
        val issuer = makeIssuer("Test")
        val eeCert = run {
            val params = endEntityParams(Vec.from(listOf(RustAllocString.from(DNS_NAME)), RustAllocString.TYPE_LAYOUT))
            // construct a certificate that uses `PrintableString` as the
            // common name value, rather than `UTF8String`.
            params.distinguishedName.push(DnType.CommonName, DnValue.PrintableString(PrintableString.tryFrom("example.com").unwrap()))
            params.signedBy(KeyPair.generateFor(RCGEN_SIGNATURE_ALG).unwrap(), issuer).expect("failed to make ee cert (this is a test bug)")
        }
        expectDnsName(eeCert.der(), DNS_NAME)
    }

    // This test reproduces https://github.com/rustls/webpki/issues/167 --- an
    // end-entity cert where the common name is an empty SEQUENCE.
    @kotlin.test.Test
    public fun emptySequenceCommonName() {
        val eeCertDer = run {
            // handcrafted cert DER produced using `ascii2der`, since `rcgen` is
            // unwilling to generate this particular weird cert.
            val bytes = Base64.decode("MIIBrjCCAVOgAwIBAgIUchTCy1dFOKTWOvKLslFAghzTxSgwCgYIKoZIzj0EAwIwDzENMAsGA1UECxMETm9uZTAeFw0yMzA5MDYxNzIxMDBaFw0zMzA5MDMxNzIxMDBaMAAwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARoHg1dTmb/bwzDqfDhumEU1kfp38LuI0GNVq1Y7ft4z+Tsja34Vv3lqJB5l1O80qk4CJZwG3wT5J7C4Jf47jQho4GbMIGYMA4GA1UdDwEB/wQEAwIFoDAdBgNVHSUEFjAUBggrBgEFBQcDAQYIKwYBBQUHAwIwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUj4xhvnzkw0aJ4mGANFgeNO+IskwwHwYDVR0jBBgwFoAUyaPa8R0DX26rKOLqGVxndWiwreowGQYDVR0RAQH/BA8wDYILZXhhbXBsZS5jb20wCgYIKoZIzj0EAwIDSQAwRgIhAPGJH8WOFsN3Ur9k1YmZ9wPI1Fix0i2CkSks4q2HBCmQAiEApvFuOcg7oAH39qrnOqrQrqRtWWgAdGiH/kVnpP/oj5s=").map { it.toUByte() }
            CertificateDer.from(bytes)
        }
        expectDnsName(eeCertDer, "example.com")
    }
}
