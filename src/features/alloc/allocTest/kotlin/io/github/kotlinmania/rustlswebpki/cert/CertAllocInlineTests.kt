// port-lint: tests cert.rs
package io.github.kotlinmania.rustlswebpki.cert

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.alloc.vec.new
import io.github.kotlinmania.rustlang.core.mem.NativeHandleTypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlswebpki.crl.types.RevocationReason
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.subjectname.GeneralName
import io.github.kotlinmania.rustlswebpki.x509.DistributionPointName
import io.github.kotlinmania.untrusted.Input
import kotlin.io.encoding.Base64

public class CertAllocInlineTests {
    @kotlin.test.Test
    public fun testSpkiRead() {
        val ee = Base64.decode("MIIB3zCCAZGgAwIBAgICEAAwBQYDK2VwMFkxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQxEjAQBgNVBAMMCVJPT1QgVEVTVDAeFw0xOTAxMTMwNzAzNTJaFw0yMTEwMDgwNzAzNTJaMFsxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQxFDASBgNVBAMMC0NMSUVOVCBURVNUMCowBQYDK2VwAyEA/loeNmwXJ1vxWB46DuZWKY2eGz/TP5ZG778Ea8c9R1yjezB5MAkGA1UdEwQCMAAwLAYJYIZIAYb4QgENBB8WHU9wZW5TU0wgR2VuZXJhdGVkIENlcnRpZmljYXRlMB0GA1UdDgQWBBRNncldgP+CVdY4HTABu0LZgMMQ4jAfBgNVHSMEGDAWgBRcJO1YTgmlmqJlt5byYyeTMmneDTAFBgMrZXADQQC7pCoeWXocBE6c17B4AoDCHmVVTIt0k8LiVai4dpqMkvnCjIaz5jUmhqqGL2DJJMlmR+HVM7LAWkL8hwL6J6gA").map { it.toUByte() }
        val cert = Cert.fromDer(Input.from(ee)).expect("failed to parse certificate")
        // How did I get this lovely string of hex bytes?
        // openssl x509 -in tests/ed25519/ee.der -pubkey -noout > pubkey.pem
        // openssl ec -pubin -in pubkey.pem -outform DER -out pubkey.der
        // xxd -plain -cols 1 pubkey.der
        val expectedSpki =
            listOf(
                0x30,
                0x2a,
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
        check(expectedSpki == cert.subjectPublicKeyInfo())
    }

    @kotlin.test.Test
    public fun testCrlDistributionPointNetflix() {
        val ee = Base64.decode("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").map { it.toUByte() }
        val inter = Base64.decode("MIIFFTCCA/2gAwIBAgIQKC4nkXkzkuQo8iGnTsk3rjANBgkqhkiG9w0BAQsFADCByjELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDlZlcmlTaWduLCBJbmMuMR8wHQYDVQQLExZWZXJpU2lnbiBUcnVzdCBOZXR3b3JrMTowOAYDVQQLEzEoYykgMTk5OSBWZXJpU2lnbiwgSW5jLiAtIEZvciBhdXRob3JpemVkIHVzZSBvbmx5MUUwQwYDVQQDEzxWZXJpU2lnbiBDbGFzcyAzIFB1YmxpYyBQcmltYXJ5IENlcnRpZmljYXRpb24gQXV0aG9yaXR5IC0gRzMwHhcNMTMxMDMxMDAwMDAwWhcNMjMxMDMwMjM1OTU5WjB+MQswCQYDVQQGEwJVUzEdMBsGA1UEChMUU3ltYW50ZWMgQ29ycG9yYXRpb24xHzAdBgNVBAsTFlN5bWFudGVjIFRydXN0IE5ldHdvcmsxLzAtBgNVBAMTJlN5bWFudGVjIENsYXNzIDMgU2VjdXJlIFNlcnZlciBDQSAtIEc0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAstgFyhx0LbUXVjnFSlIJluhL2AzxaJ+aQihiw6UwU35VEYJbA3oNL+F5BMm0lncZgQGUWfm893qZJ4Itt4PdWid/sgN6nFMl6UgfRk/InSn4vnlW9vf92Tpo2otLgjNBEsPIPMzWlnqEIRoiBAMnF4scaGGTDw5RgDMdtLXO637QYqzus3sBdO9pNevK1T2p7peYyo2qRA4lmUoVlqTObQJUHypqJuIGOmNIrLRM0XWTUP8TL9ba4cYY9Z/JJV3zADreJk20KQnNDz0jbxZKgRb78oMQw7jW2FUyPfG9D72MUpVKFpd6UiFjdS8W+cRmvvW1Cdj/JwDNRHxvSz+w9wIDAQABo4IBQDCCATwwHQYDVR0OBBYEFF9gz2GQVd+EQxSKYCqy9Xr0QxjvMBIGA1UdEwEB/wQIMAYBAf8CAQAwawYDVR0gBGQwYjBgBgpghkgBhvhFAQc2MFIwJgYIKwYBBQUHAgEWGmh0dHA6Ly93d3cuc3ltYXV0aC5jb20vY3BzMCgGCCsGAQUFBwICMBwaGmh0dHA6Ly93d3cuc3ltYXV0aC5jb20vcnBhMC8GA1UdHwQoMCYwJKAioCCGHmh0dHA6Ly9zLnN5bWNiLmNvbS9wY2EzLWczLmNybDAOBgNVHQ8BAf8EBAMCAQYwKQYDVR0RBCIwIKQeMBwxGjAYBgNVBAMTEVN5bWFudGVjUEtJLTEtNTM0MC4GCCsGAQUFBwEBBCIwIDAeBggrBgEFBQcwAYYSaHR0cDovL3Muc3ltY2QuY29tMA0GCSqGSIb3DQEBCwUAA4IBAQBbF1K+1lZ79Pc0CUuWysf2IdBpgO/nmhnoJOJ/2S9h3RPrWmXk4WqQy04q6YoW51KN9kMbRwUNgKOomv4p07wdKNWlStRxPA91xQtzPwBIZXkNq2oeJQzAAt5mrL1LBmuaV4oqgX5nm7pSYHPEFfe7wVDJCKW6V0o6GxBzHOF7tpQDS65RsIJAOloknO4NWF2uuil6yjOesoHCL47BJ89A8AShP/U3wsr8rFNtqVNpT+F2ZAwlgak3A/I5czTSwXx4GByoaxbn5+CdKa/Y5Gk5eZVpuXtcXQGc1PfzSEUTZJXXCm5y2kMiJG8+WnDcwJLgLeVX+OQrJ+71/xuzAYN6").map { it.toUByte() }
        val eeCert = Cert.fromDer(Input.from(ee)).expect("failed to parse EE cert")
        val cert = Cert.fromDer(Input.from(inter)).expect("failed to parse certificate")
        // The end entity certificate shouldn't have a distribution point.
        check(eeCert.crlDistributionPoints == null)
        // We expect to be able to parse the intermediate certificate's CRL distribution points.
        val crlDistributionPoints =
            run<Result<Vec<CrlDistributionPoint, Global>, Error>> { val collectAcc = Vec.new<CrlDistributionPoint>(NativeHandleTypeLayout<CrlDistributionPoint>()); for (collectItem in (cert
                .crlDistributionPoints() ?: error("missing distribution points extension"))) { when (collectItem) { is Result.Ok<*, *> -> collectAcc.push(collectItem.okValue()); is Result.Err<*, *> -> return@run Result.Err<Vec<CrlDistributionPoint, Global>, Error>(collectItem.errValue()) } }; Result.Ok<Vec<CrlDistributionPoint, Global>, Error>(collectAcc) }
                .expect("failed to parse distribution points")
        // There should be one distribution point present.
        check(crlDistributionPoints.len() == 1)
        val crlDistributionPoint = (crlDistributionPoints.first() ?: error("missing distribution point"))
        // The distribution point shouldn't have revocation reasons listed.
        check(crlDistributionPoint.reasons == null)
        // The distribution point shouldn't have a CRL issuer listed.
        check(crlDistributionPoint.crlIssuer == null)
        // We should be able to parse the distribution point name.
        val distributionPointName = crlDistributionPoint.names().expect("failed to parse distribution point names").expect("missing distribution point name")
        // We expect the distribution point name to be a sequence of GeneralNames, not a name
        // relative to the CRL issuer.
        val names1 =
            when (distributionPointName) {
                DistributionPointName.NameRelativeToCrlIssuer -> {
                    error("unexpected name relative to crl issuer")
                }
                is DistributionPointName.FullName -> {
                    val (names) = distributionPointName
                    names
                }
            }
        // The general names should parse.
        val names2 = names1.collect<Result<Vec, Error>>().expect("failed to parse general names")
        // There should be one general name.
        check(names2.len() == 1)
        val name = (names2.first() ?: error("missing general name"))
        // The general name should be a URI matching the expected value.
        when (name) {
            is GeneralName.UniformResourceIdentifier -> {
                val (uri) = name
                check(uri.asSliceLessSafe() == ("http://s.symcb.com/pca3-g3.crl").encodeToByteArray().map { it.toUByte() })
            }
            else -> error("unexpected general name type")
        }
    }

    @kotlin.test.Test
    public fun testCrlDistributionPointWithReasons() {
        val der = Base64.decode("MIIBvTCCAWOgAwIBAgIUD0VE0rB/A036UXTrElJ/iBLdy+0wCgYIKoZIzj0EAwIwRDErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTEVMBMGA1UECgwMd2l0aF9yZWFzb25zMB4XDTg2MTIyMzAxNTkxMVoXDTg2MTIyMzAyMDAxMVowRDErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTEVMBMGA1UECgwMd2l0aF9yZWFzb25zMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQSDZ7pRgWE5PmtCbG61T4XhEvyIE0lYvJRN+tPVGHCLn8UpoWfGm1IAFh0zqQOnf3dfJER5cm75cT0fRgj5I/aMzMDEwLwYDVR0fBCgwJjAkoB6gHIYaaHR0cDovL2V4YW1wbGUuY29tL2NybC5kZXKBAgRQMAoGCCqGSM49BAMCA0gAMEUCIEUpwRfvMvNi7YCJWdC92sQhyjMfOKxsSSH/5MpKJi3+AiEA6HmFeasUcgAB94QRzeCUJDtCds4khE8Zfvr+ooleZW8=").map { it.toUByte() }
        val cert = Cert.fromDer(Input.from(der)).expect("failed to parse certificate")
        // We expect to be able to parse the intermediate certificate's CRL distribution points.
        val crlDistributionPoints =
            run<Result<Vec<CrlDistributionPoint, Global>, Error>> { val collectAcc = Vec.new<CrlDistributionPoint>(NativeHandleTypeLayout<CrlDistributionPoint>()); for (collectItem in (cert
                .crlDistributionPoints() ?: error("missing distribution points extension"))) { when (collectItem) { is Result.Ok<*, *> -> collectAcc.push(collectItem.okValue()); is Result.Err<*, *> -> return@run Result.Err<Vec<CrlDistributionPoint, Global>, Error>(collectItem.errValue()) } }; Result.Ok<Vec<CrlDistributionPoint, Global>, Error>(collectAcc) }
                .expect("failed to parse distribution points")
        // There should be one distribution point present.
        check(crlDistributionPoints.len() == 1)
        val crlDistributionPoint = (crlDistributionPoints.first() ?: error("missing distribution point"))
        // The distribution point should include the expected revocation reasons, and no others.
        val reasons = crlDistributionPoint.reasons.asRef().expect("missing revocation reasons")
        val expected = listOf(RevocationReason.KeyCompromise, RevocationReason.AffiliationChanged)
        for (reason in RevocationReason.iter()) {
            when (expected.contains(reason)) {
                true -> check(reasons.bitSet(reason.toInt()))
                false -> check(!reasons.bitSet(reason.toInt()))
            }
        }
    }

    @kotlin.test.Test
    public fun testCrlDistributionPointWithCrlIssuer() {
        val der = Base64.decode("MIIB0zCCAXigAwIBAgIUEanljqkYcuUBd1h2QNVrJRMocm4wCgYIKoZIzj0EAwIwRzErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTEYMBYGA1UECgwPd2l0aF9jcmxfaXNzdWVyMB4XDTg2MTIyMzAxNTkxMVoXDTg2MTIyMzAyMDAxMVowRzErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTEYMBYGA1UECgwPd2l0aF9jcmxfaXNzdWVyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQSDZ7pRgWE5PmtCbG61T4XhEvyIE0lYvJRN+tPVGHCLn8UpoWfGm1IAFh0zqQOnf3dfJER5cm75cT0fRgj5I/aNCMEAwPgYDVR0fBDcwNTAzojGkLzAtMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0kAMEYCIQDQ7o78Z75fKMrspe4uDpZr9xUuspvE8tjFJnarVzVFYgIhAOXuubdhVoqZrvQWHPiiZpjTpFDe/6b8698DqRtVjR2J").map { it.toUByte() }
        val cert = Cert.fromDer(Input.from(der)).expect("failed to parse certificate")
        // We expect to be able to parse the intermediate certificate's CRL distribution points.
        val crlDistributionPoints =
            run<Result<Vec<CrlDistributionPoint, Global>, Error>> { val collectAcc = Vec.new<CrlDistributionPoint>(NativeHandleTypeLayout<CrlDistributionPoint>()); for (collectItem in (cert
                .crlDistributionPoints() ?: error("missing distribution points extension"))) { when (collectItem) { is Result.Ok<*, *> -> collectAcc.push(collectItem.okValue()); is Result.Err<*, *> -> return@run Result.Err<Vec<CrlDistributionPoint, Global>, Error>(collectItem.errValue()) } }; Result.Ok<Vec<CrlDistributionPoint, Global>, Error>(collectAcc) }
                .expect("failed to parse distribution points")
        // There should be one distribution point present.
        check(crlDistributionPoints.len() == 1)
        val crlDistributionPoint = (crlDistributionPoints.first() ?: error("missing distribution point"))
        // The CRL issuer should be present, but not anything else.
        check(crlDistributionPoint.crlIssuer != null)
        check(crlDistributionPoint.distributionPoint == null)
        check(crlDistributionPoint.reasons == null)
    }

    @kotlin.test.Test
    public fun testCrlDistributionPointBadDer() {
        // Created w/
        // ascii2der -i tests/crlDistribPoint/unknownTag.der.txt -o tests/crlDistribPoint/unknownTag.der
        val der = Base64.decode("MIIBvDCCAWOgAwIBAgIUeS6w/bd9yOj0hIgq4/1vhZ8VAxAwCgYIKoZIzj0EAwIwRDErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTEVMBMGA1UECgwMd2l0aF9yZWFzb25zMB4XDTg2MTIyMzAxNTkxMVoXDTg2MTIyMzAyMDAxMVowRDErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTEVMBMGA1UECgwMd2l0aF9yZWFzb25zMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4bku6mitjIlEg+G8/aRYxOsWtkzPRfthq7VHu997kiZs9Fhva10swkuKYcUnn8LzxZ24vsMTz1KoW7Q4w/hM96MzMDEwLwYDVR0fBCgwJjAkoB6gHIYaaHR0cDovL2V4YW1wbGUuY29tL2NybC5kZXKEAgRQMAoGCCqGSM49BAMCA0cAMEQCIAKW66MuFV6+INGxwJLA5maXGVTnE+6rPnI/Fa0zFJK5AiBwF6uz/Nwavb4cOJfnbUkBPlNBX9IT9I34QBjJ4O6YXg==").map { it.toUByte() }
        val cert = Cert.fromDer(Input.from(der)).expect("failed to parse certificate")
        // We expect there to be a distribution point extension, but parsing it should fail
        // due to the unknown tag in the SEQUENCE.
        val result = run<Result<Vec<CrlDistributionPoint, Global>, Error>> { val collectAcc = Vec.new<CrlDistributionPoint>(NativeHandleTypeLayout<CrlDistributionPoint>()); for (collectItem in (cert.crlDistributionPoints() ?: error("missing distribution points extension"))) { when (collectItem) { is Result.Ok<*, *> -> collectAcc.push(collectItem.okValue()); is Result.Err<*, *> -> return@run Result.Err<Vec<CrlDistributionPoint, Global>, Error>(collectItem.errValue()) } }; Result.Ok<Vec<CrlDistributionPoint, Global>, Error>(collectAcc) }
        check(when {
            result is Result.Err && result.errValue() == Error.BadDer -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun testCrlDistributionPointOnlyReasons() {
        // Created w/
        // ascii2der -i tests/crlDistribPoint/onlyReasons.der.txt -o tests/crlDistribPoint/onlyReasons.der
        val der = Base64.decode("MIIBnDCCAUOgAwIBAgIUeS6w/bd9yOj0hIgq4/1vhZ8VAxAwCgYIKoZIzj0EAwIwRDErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTEVMBMGA1UECgwMd2l0aF9yZWFzb25zMB4XDTg2MTIyMzAxNTkxMVoXDTg2MTIyMzAyMDAxMVowRDErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTEVMBMGA1UECgwMd2l0aF9yZWFzb25zMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4bku6mitjIlEg+G8/aRYxOsWtkzPRfthq7VHu997kiZs9Fhva10swkuKYcUnn8LzxZ24vsMTz1KoW7Q4w/hM96MTMBEwDwYDVR0fBAgwBjAEgQIEUDAKBggqhkjOPQQDAgNHADBEAiACluujLhVeviDRscCSwOZmlxlU5xPuqz5yPxWtMxSSuQIgcBers/zcGr2+HDiX521JAT5TQV/SE/SN+EAYyeDumF4=").map { it.toUByte() }
        val cert = Cert.fromDer(Input.from(der)).expect("failed to parse certificate")
        // We expect there to be a distribution point extension, but parsing it should fail
        // because no distribution points or cRLIssuer are set in the SEQUENCE, just reason codes.
        val result = run<Result<Vec<CrlDistributionPoint, Global>, Error>> { val collectAcc = Vec.new<CrlDistributionPoint>(NativeHandleTypeLayout<CrlDistributionPoint>()); for (collectItem in (cert.crlDistributionPoints() ?: error("missing distribution points extension"))) { when (collectItem) { is Result.Ok<*, *> -> collectAcc.push(collectItem.okValue()); is Result.Err<*, *> -> return@run Result.Err<Vec<CrlDistributionPoint, Global>, Error>(collectItem.errValue()) } }; Result.Ok<Vec<CrlDistributionPoint, Global>, Error>(collectAcc) }
        check(when {
            result is Result.Err && result.errValue() == Error.MalformedExtensions -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun testCrlDistributionPointNameRelativeToIssuer() {
        val der = Base64.decode("MIIBzDCCAXOgAwIBAgIUYvo2Yj+PPBs15hZSvOziYU783xYwCgYIKoZIzj0EAwIwUjErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTEjMCEGA1UECgwaZHBfbmFtZV9yZWxhdGl2ZV90b19pc3N1ZXIwHhcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWjBSMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMSMwIQYDVQQKDBpkcF9uYW1lX3JlbGF0aXZlX3RvX2lzc3VlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABEEg2e6UYFhOT5rQmxutU+F4RL8iBNJWLyUTfrT1Rhwi5/FKaFnxptSABYdM6kDp393XyREeXJu+XE9H0YI+SP2jJzAlMCMGA1UdHwQcMBowGKAWoRQwEgYDVQQDDAtleGFtcGxlLmNvbTAKBggqhkjOPQQDAgNHADBEAiB84t98Udrq6Ba/93xRL2fFAaYrmXc8X4/uLUENavKiWAIgbj+Z8ffC89Ru655DWatvNnTge3hVdgeY7XIodEBS1U4=").map { it.toUByte() }
        val cert = Cert.fromDer(Input.from(der)).expect("failed to parse certificate")
        // We expect to be able to parse the intermediate certificate's CRL distribution points.
        val crlDistributionPoints =
            run<Result<Vec<CrlDistributionPoint, Global>, Error>> { val collectAcc = Vec.new<CrlDistributionPoint>(NativeHandleTypeLayout<CrlDistributionPoint>()); for (collectItem in (cert
                .crlDistributionPoints() ?: error("missing distribution points extension"))) { when (collectItem) { is Result.Ok<*, *> -> collectAcc.push(collectItem.okValue()); is Result.Err<*, *> -> return@run Result.Err<Vec<CrlDistributionPoint, Global>, Error>(collectItem.errValue()) } }; Result.Ok<Vec<CrlDistributionPoint, Global>, Error>(collectAcc) }
                .expect("failed to parse distribution points")
        // There should be one distribution point present.
        check(crlDistributionPoints.len() == 1)
        val crlDistributionPoint = (crlDistributionPoints.first() ?: error("missing distribution point"))
        check(crlDistributionPoint.crlIssuer == null)
        check(crlDistributionPoint.reasons == null)
        // We should be able to parse the distribution point name.
        val distributionPointName = crlDistributionPoint.names().expect("failed to parse distribution point names").expect("missing distribution point name")
        // We expect the distribution point name to be a name relative to the CRL issuer.
        check(when (distributionPointName) {
            DistributionPointName.NameRelativeToCrlIssuer -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun testCrlDistributionPointUnknownNameTag() {
        // Created w/
        // ascii2der -i tests/crlDistribPoint/unknownDpNameTag.der.txt > tests/crlDistribPoint/unknownDpNameTag.der
        val der = Base64.decode("MIIBtTCCAVugAwIBAgIUSjGDg9hfywFW8G4sa59128yok3AwCgYIKoZIzj0EAwIwRDErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTEVMBMGA1UECgwMd2l0aF9yZWFzb25zMB4XDTg2MTIyMzAxNTkxMVoXDTg2MTIyMzAyMDAxMVowRDErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTEVMBMGA1UECgwMd2l0aF9yZWFzb25zMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmDM6C2G7sSa8sT+fOC6hFaB+h84NpbeeWN6pgX+4HlSTHJ8fE7n6Fa4sXi8bY6WSYMqQ/tKDwVmmwjvOJ0oeJqMrMCkwJwYDVR0fBCAwHjAcoBqkGDAWBgNVBAMMD2NyeXB0b2dyYXBoeS5pbzAKBggqhkjOPQQDAgNIADBFAiAW+bV//ppEdO5hotxIHjBIxwzbziKx4RKktkFlew4qfwIhAMjJKVXchfx0Gp6AzjFDZbM0heWt0VJY+nitipsNwDEi").map { it.toUByte() }
        val cert = Cert.fromDer(Input.from(der)).expect("failed to parse certificate")
        // We expect to be able to parse the intermediate certificate's CRL distribution points.
        val crlDistributionPoints =
            run<Result<Vec<CrlDistributionPoint, Global>, Error>> { val collectAcc = Vec.new<CrlDistributionPoint>(NativeHandleTypeLayout<CrlDistributionPoint>()); for (collectItem in (cert
                .crlDistributionPoints() ?: error("missing distribution points extension"))) { when (collectItem) { is Result.Ok<*, *> -> collectAcc.push(collectItem.okValue()); is Result.Err<*, *> -> return@run Result.Err<Vec<CrlDistributionPoint, Global>, Error>(collectItem.errValue()) } }; Result.Ok<Vec<CrlDistributionPoint, Global>, Error>(collectAcc) }
                .expect("failed to parse distribution points")
        // There should be one distribution point present.
        check(crlDistributionPoints.len() == 1)
        val crlDistributionPoint = (crlDistributionPoints.first() ?: error("missing distribution point"))
        // Parsing the distrubition point names should fail due to the unknown name tag.
        val result = crlDistributionPoint.names()
        check(when {
            result is Result.Err && result.errValue() == Error.BadDer -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun testCrlDistributionPointMultiple() {
        fun getNames(point: CrlDistributionPoint): Iterator<Result<GeneralName, Error>> =
            when (val matchVal = (point.names().expect("failed to parse distribution point names") ?: error("missing distribution point name"))) {
                DistributionPointName.NameRelativeToCrlIssuer -> {
                    error("unexpected relative name")
                }
                is DistributionPointName.FullName -> {
                    val (names) = matchVal
                    names
                }
            }
        fun uriBytes(name: GeneralName): List<UByte> =
            when (name) {
                is GeneralName.UniformResourceIdentifier -> {
                    val (uri) = name
                    uri.asSliceLessSafe()
                }
                else -> error("unexpected name type")
            }
        val der = Base64.decode("MIICHTCCAcOgAwIBAgIUJ+zi3xglwq6slaqPzEo+c9e3DxQwCgYIKoZIzj0EAwIwVDErMCkGA1UEAwwiY3JsLWRpc3RyaWItcG9pbnQtdGVzdC5leGFtcGxlLmNvbTElMCMGA1UECgwcbXVsdGlwbGVfZGlzdHJpYnV0aW9uX3BvaW50czAeFw04NjEyMjMwMTU5MTFaFw04NjEyMjMwMjAwMTFaMFQxKzApBgNVBAMMImNybC1kaXN0cmliLXBvaW50LXRlc3QuZXhhbXBsZS5jb20xJTAjBgNVBAoMHG11bHRpcGxlX2Rpc3RyaWJ1dGlvbl9wb2ludHMwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARBINnulGBYTk+a0JsbrVPheES/IgTSVi8lE3609UYcIufxSmhZ8abUgAWHTOpA6d/d18kRHlybvlxPR9GCPkj9o3MwcTBvBgNVHR8EaDBmMCKgIKAehhxodHRwOi8vZXhhbXBsZS5jb20vY3JsLjEuZGVyMECgPqA8hhxodHRwOi8vZXhhbXBsZS5jb20vY3JsLjIuZGVyhhxodHRwOi8vZXhhbXBsZS5jb20vY3JsLjMuZGVyMAoGCCqGSM49BAMCA0gAMEUCIQCfRjNGhCRiz2Fd/ZU+mcX0UxOnWjNBn/SwgoC32I5UIwIgcWV/QQIiJ+7PE14xsNJF1bFaLGwYtSSt5gG14VLrTKw=").map { it.toUByte() }
        val cert = Cert.fromDer(Input.from(der)).expect("failed to parse certificate")
        // We expect to be able to parse the intermediate certificate's CRL distribution points.
        val crlDistributionPoints =
            run<Result<Vec<CrlDistributionPoint, Global>, Error>> { val collectAcc = Vec.new<CrlDistributionPoint>(NativeHandleTypeLayout<CrlDistributionPoint>()); for (collectItem in (cert
                .crlDistributionPoints() ?: error("missing distribution points extension"))) { when (collectItem) { is Result.Ok<*, *> -> collectAcc.push(collectItem.okValue()); is Result.Err<*, *> -> return@run Result.Err<Vec<CrlDistributionPoint, Global>, Error>(collectItem.errValue()) } }; Result.Ok<Vec<CrlDistributionPoint, Global>, Error>(collectAcc) }
                .expect("failed to parse distribution points")
        // There should be two distribution points present.
        val (pointA, pointB) = Pair((crlDistributionPoints.first() ?: error("missing first distribution point")), (crlDistributionPoints.get(1) ?: error("missing second distribution point")))
        // We expect to find three URIs across the two distribution points.
        val expectedNames = listOf(("http://example.com/crl.1.der").encodeToByteArray().map { it.toUByte() }, ("http://example.com/crl.2.der").encodeToByteArray().map { it.toUByte() }, ("http://example.com/crl.3.der").encodeToByteArray().map { it.toUByte() })
        val allNames = getNames(pointA).chain(getNames(pointB)).collect<Result<Vec, Error>>().expect("failed to parse names")
        check(Vec.from(allNames.iter().map(::uriBytes).toList()) == expectedNames)
    }
}
