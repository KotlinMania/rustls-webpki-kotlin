// port-lint: tests cert.rs
package io.github.kotlinmania.rustlswebpki.cert

import io.github.kotlinmania.untrusted.Input
import kotlin.io.encoding.Base64

public class CertInlineTests {
    // Note: cert.parseCert is crate-local visibility, and EndEntityCert doesn't expose the
    // inner Cert, or the serial number. As a result we test that the raw serial value
    // is read correctly here instead of in tests/integration.rs.
    @kotlin.test.Test
    public fun testSerialRead() {
        val ee = Base64.decode("MIIDEzCCAfugAwIBAgIF/yFSQREwDQYJKoZIhvcNAQELBQAwHTEbMBkGA1UEAwwSZGVtby5zZXJpYWxuZWcuY29tMB4XDTIyMTEwMjE1MDAwOVoXDTMyMDgwMTE1MDAwOVowHTEbMBkGA1UEAwwSZGVtby5zZXJpYWxuZWcuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAugbatvk2OAuTqB4d2iY9q/hTfCgIHCQDnTCyzy0jHVWjSKqTZUBZA0/tc8Ndzk/xTLYCUvIeyOlyx5ckUUCjJ2EgJJ1ahW9stGqpmC7lLZiL2n8KrV50Y0YVhchIchZzt2q+pntpa01aE6KGV6+NPvk2ItK1aLCxh+aMaqrH7WVMAeOU2sYWmp2AJGVLuevhg7sBkYrZ6KjNm4zP75ciELMTv2ZCHSQozZz5/NHQM40t1OtyWXxrFf7g1na37fDfIG4OqLhl2Nodj9sOYbL4daZKcIYeACF+JnSr1yf8esfoaGxtr2O1uFxpeKmu3xq53m4lKnOW8y0FgxJ4CC/dUQIDAQABo1owWDAfBgNVHSMEGDAWgBSkiJ3B7fN8MDDY6+yEbXSdZNFG5TAJBgNVHRMEAjAAMAsGA1UdDwQEAwIE8DAdBgNVHREEFjAUghJkZW1vLnNlcmlhbG5lZy5jb20wDQYJKoZIhvcNAQELBQADggEBAGbp/UmAgPklk+J+9IM2JYWIqUSScXavsYZXl3mD4ByYS2MRfkuPCGnFHe0YiCvx2HMRnoEr3J+lKnHONKyMcA2biiuFjRd5om5uDi/2+Q3bjMPCCeijQEnW87RpTg/3Ncci+hztHtbWHRvyeRKXR0sYymsZ7/R7S730mpzg/NfClpi0YZxRCyy1fBbm/eaxkFU947AK/Eu+gDOKo/FHAU9ylYNn5USiH/hLHUgxOCrwsoqrtteXZ4UaMTSSqGF7P7Sw8T8ypeGyqSSw6OnJvR0XGDcS9PCBETrqL5IrlFULcvt6a2b8pVGYymdQGcPuRa1JgN25WhU1UdJRFMxKLqc=").map { it.toUByte() }
        val cert = Cert.fromDer(Input.from(ee)).expect("failed to parse certificate")
        check(cert.serial.asSliceLessSafe() == listOf(255, 33, 82, 65, 17))
        val ee1 = Base64.decode("MIIDcTCCAlmgAwIBAgIVAOYJ/nrqAGiM4CS07SAbH+9StETRMA0GCSqGSIb3DQEBBQUAMFAxCzAJBgNVBAYTAlBMMSgwJgYDVQQKDB9LcmFqb3dhIEl6YmEgUm96bGljemVuaW93YSBTLkEuMRcwFQYDVQQDDA5TWkFGSVIgUk9PVCBDQTAeFw0xMTEyMDYxMTEwNTdaFw0zMTEyMDYxMTEwNTdaMFAxCzAJBgNVBAYTAlBMMSgwJgYDVQQKDB9LcmFqb3dhIEl6YmEgUm96bGljemVuaW93YSBTLkEuMRcwFQYDVQQDDA5TWkFGSVIgUk9PVCBDQTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKxHL49ZMTml6g3wpYwrvQKkvc0Kc6oJ5sxfgmp1qZfluwbv88BdocHSiXlY8NzrVYzuWBp7J/9KULMAoWoTIzOQ6C9TNm4YbA9A1jdX1wYNL5Akylf8W5L/I4BXhT9KnlI6x+a7BVAmnr/Ttl+utT/Asms2fRfEsF2vZPMxH4UFqOAhFjxTkmJWf2Cu4nvRQJHcttB+cEAoag/hERt/+tzo4URz6x6r19toYmxx4FjjBkUhWQw1X21re//Hof2+0YgiwYT84zLbeqDqCOMOXxvH480yGDkh/QoazWX3U75HQExT/iJlwnu7I1V6HXztKIwCBjsxffbH3jOshCJtywcCAwEAAaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFFOSo33/gnbwM9TrkmdHYTMbaDsqMA0GCSqGSIb3DQEBBQUAA4IBAQA5UFWd5EL/pBviIMm1zD2JLUCpp0mJG7JkwznIOzawhGmFFaxGoxAhQBEghaP+E0KR66oAwVC6xe32QUVSHfWqWndzbODzLB8yj7WAR0cDM45ZngSBPBuFE3WuGLJX9g100ETfIX+4YBR/4NR/uvTnpnd9ete7Whl0ZfY94yuu4xQqB5QFv+P7IXXVlTOjkjuGXEcyQAjQzbFaT9vIABSbeCXWBbjvOXukJy6WgAiclzGNSYprre8RyyddfmjW9HIGwsIO03EldivvqEYL1Hv1w/Pur+6FUEOaL68PEIUovfgwIB2BAw+vZDuwcH0mX548PojGyg434cDjkSXa3mHF").map { it.toUByte() }
        val cert1 = Cert.fromDer(Input.from(ee1)).expect("failed to parse certificate")
        check(cert1.serial.asSliceLessSafe() == listOf(0, 230, 9, 254, 122, 234, 0, 104, 140, 224, 36, 180, 237, 32, 27, 31, 239, 82, 180, 68, 209))
    }
}
