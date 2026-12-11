// port-lint: tests trust_anchor.rs
package io.github.kotlinmania.rustlswebpki.trustanchor

import io.github.kotlinmania.rcgen.certificate.CertificateParams
import io.github.kotlinmania.rcgen.certificate.CustomExtension
import io.github.kotlinmania.rcgen.keypair.KeyPair
import io.github.kotlinmania.rcgen.signalgo.PKCS_ECDSA_P256_SHA256
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlspkitypes.CertificateDer

internal fun certWithCriticalExtension(oid: List<ULong>): CertificateDer {
    val params = CertificateParams.new(Vec.from(listOf("example.com"))).unwrap()
    val ext = CustomExtension.fromOidContent(oid, Vec.from(listOf(1u.toUByte(), 2u.toUByte()), PrimitiveLayouts.U8))
    ext.setCriticality(true)
    params.customExtensions.push(ext)
    val key = KeyPair.generateFor(PKCS_ECDSA_P256_SHA256).unwrap()
    val cert = params.selfSigned(key).unwrap()
    return CertificateDer.from(cert.der().toVec())
}

public class TrustAnchorInlineTests {
    // OID 1.2.3.4 -- not under the id-ce arc, so `ExtensionOid.lookup` returns `None`.
    // This exercises the unknown-OID path in `rememberExtension`.
    @kotlin.test.Test
    public fun anchorIgnoresCriticalExtensionWithUnknownOid() {
        val der = certWithCriticalExtension(listOf(1uL, 2uL, 3uL, 4uL))
        anchorFromTrustedCert(der).expect("critical extension with unknown OID should be ignored for trust anchors")
    }

    // OID 2.5.29.99 -- under the id-ce arc, so `ExtensionOid.lookup` returns
    // `Some(Standard(99))`, but 99 isn't handled in `rememberCertExtension`.
    // This exercises the unsupported-extension path in `rememberCertExtension`.
    @kotlin.test.Test
    public fun anchorIgnoresCriticalExtensionWithUnknownIdCeOid() {
        val der = certWithCriticalExtension(listOf(2uL, 5uL, 29uL, 99uL))
        anchorFromTrustedCert(der).expect("critical id-ce extension with unknown OID should be ignored for trust anchors")
    }
}
