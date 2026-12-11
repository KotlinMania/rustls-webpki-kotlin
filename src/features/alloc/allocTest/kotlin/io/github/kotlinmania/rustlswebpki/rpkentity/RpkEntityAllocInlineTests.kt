// port-lint: tests rpk_entity.rs
package io.github.kotlinmania.rustlswebpki.rpkentity

import io.github.kotlinmania.rustlspkitypes.SubjectPublicKeyInfoDer
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import kotlin.io.encoding.Base64

public class RpkEntityAllocInlineTests {
    @kotlin.test.Test
    public fun testEeReadForRpk() {
        // Try to read an end entity certificate into a RawPublicKeyEntity.
        // It will fail to parse the key value since we expect no unused bits.
        val ee = Base64.decode("MIIB3zCCAZGgAwIBAgICEAAwBQYDK2VwMFkxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQxEjAQBgNVBAMMCVJPT1QgVEVTVDAeFw0xOTAxMTMwNzAzNTJaFw0yMTEwMDgwNzAzNTJaMFsxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQxFDASBgNVBAMMC0NMSUVOVCBURVNUMCowBQYDK2VwAyEA/loeNmwXJ1vxWB46DuZWKY2eGz/TP5ZG778Ea8c9R1yjezB5MAkGA1UdEwQCMAAwLAYJYIZIAYb4QgENBB8WHU9wZW5TU0wgR2VuZXJhdGVkIENlcnRpZmljYXRlMB0GA1UdDgQWBBRNncldgP+CVdY4HTABu0LZgMMQ4jAfBgNVHSMEGDAWgBRcJO1YTgmlmqJlt5byYyeTMmneDTAFBgMrZXADQQC7pCoeWXocBE6c17B4AoDCHmVVTIt0k8LiVai4dpqMkvnCjIaz5jUmhqqGL2DJJMlmR+HVM7LAWkL8hwL6J6gA").map { it.toUByte() }
        val eeDer = SubjectPublicKeyInfoDer.from(ee.asSlice())
        check(RawPublicKeyEntity.tryFrom(eeDer).expectErr("unexpectedly parsed certificate") == Error.TrailingData(DerTypeId.BitString))
    }

    @kotlin.test.Test
    public fun testSpkiReadForRpk() {
        val pubkey = Base64.decode("MCowBQYDK2VwAyEA/loeNmwXJ1vxWB46DuZWKY2eGz/TP5ZG778Ea8c9R1w=").map { it.toUByte() }
        val spkiDer = SubjectPublicKeyInfoDer.from(pubkey.asSlice())
        val rpk = RawPublicKeyEntity.tryFrom(spkiDer).expect("failed to parse rpk")
        // Retrieved the SPKI from the pubkey.der using the following commands (as in [cert.testSpkiRead]):
        // xxd -plain -cols 1 tests/ed255519/ee-pubkey.der
        val expectedSpki =
            listOf(
                0x30,
                0x05,
                0x06,
                0x03,
                0x2b,
                0x65,
                0x70,
                0x03,
                0x21,
                0x00,
                0xfe,
                0x5a,
                0x1e,
                0x36,
                0x6c,
                0x17,
                0x27,
                0x5b,
                0xf1,
                0x58,
                0x1e,
                0x3a,
                0x0e,
                0xe6,
                0x56,
                0x29,
                0x8d,
                0x9e,
                0x1b,
                0x3f,
                0xd3,
                0x3f,
                0x96,
                0x46,
                0xef,
                0xbf,
                0x04,
                0x6b,
                0xc7,
                0x3d,
                0x47,
                0x5c,
            )
        check(expectedSpki == rpk.inner.asSliceLessSafe())
    }
}
