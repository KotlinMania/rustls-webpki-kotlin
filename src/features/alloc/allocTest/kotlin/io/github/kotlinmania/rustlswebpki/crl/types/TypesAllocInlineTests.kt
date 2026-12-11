// port-lint: tests crl/types.rs
package io.github.kotlinmania.rustlswebpki.crl.types

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.mem.NativeHandleTypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.time.Duration
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.rustlswebpki.cert.Cert
import io.github.kotlinmania.rustlswebpki.endentity.EndEntityCert
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.subjectname.GeneralName
import io.github.kotlinmania.rustlswebpki.verifycert.PartialPath
import io.github.kotlinmania.rustlswebpki.x509.DistributionPointName
import io.github.kotlinmania.untrusted.Input
import kotlin.io.encoding.Base64

public class TypesAllocInlineTests {
    @kotlin.test.Test
    public fun parseIssuingDistributionPointExt() {
        val crl = Base64.decode("MIIDLjCCAhYCAQEwDQYJKoZIhvcNAQELBQAwWzELMAkGA1UEBhMCUEExJDAiBgNVBAoMG1RydXN0Q29yIFN5c3RlbXMgUy4gZGUgUi5MLjEmMCQGA1UEAwwdVHJ1c3RDb3IgRFYgU1NMIENBIC0gRzIgLSBSU0EXDTIzMDQyMTEzMjUxNVoXDTIzMDQyNTEzMjUxNFowggESMCsCDEsaRAq315xnmt8RABcNMjIwNTE5MTQxNTIxWjAMMAoGA1UdFQQDCgEDMCsCDFUpoHSrryQG0YXBABcNMjIwNjExMTIxODA3WjAMMAoGA1UdFQQDCgEDMCwCDQDkjyInOyJpvndssAAXDTIyMDYwMTE2MTcxMFowDDAKBgNVHRUEAwoBAzAsAg0A92k4sBTb4Bceso0AFw0yMjA0MzAwMDQzMDZaMAwwCgYDVR0VBAMKAQMwLAINANAImzDIn9/G2dpeABcNMjIwODA3MTI1NTE1WjAMMAoGA1UdFQQDCgEDMCwCDQDeCj3BgR0p/R5ZSwAXDTIyMDUyMjA3NDg0NlowDDAKBgNVHRUEAwoBA6BxMG8wHwYDVR0jBBgwFoAUEuwenLT/wyQXi57wvHDVHi9gdFcwCwYDVR0UBAQCAgyrMD8GA1UdHAEB/wQ1MDOgMaAvhi1odHRwOi8vY3JsLnRydXN0Y29yLmNhL3N1Yi9kdi1zc2wtcnNhLXMtMC5jcmwwDQYJKoZIhvcNAQELBQADggEBAJoLt+Xkw4RFer6gaJvy82hlrSNpj1AQo1199KZM/QLuYAjPRNdsI/Jxcr4FlQ7ZFCVGrcuuWWR9jbhP09C8w4vk8KhL5vEy1x+lOliFDni2wGW4tH8yXZybmVDcYXgsaWRZFXpE2cdzWysA5p5GJdbPYoXj61mEaSBcg8gHdhj2DPpZB1yAxMQ/LPn1ttbf+//KgZ0hvA4RJjXBWS6U2r5BVa4v+I74KZKEIlKrmopqUBig3sznW6yDApB7GFXgqFADKowv6QdpKBux7JztfCVA1eh0aAasOR7ImQtCXeskHPuFRQwawBJ0L12D8lDj6OYF34/VZQJT6CP5IN1vFYU=").map { it.toUByte() }
        val crl1 = BorrowedCertRevocationList.fromDer(crl).unwrap()
        // We should be able to parse the issuing distribution point extension.
        val crlIssuingDp = (crl1.issuingDistributionPoint ?: error("missing crl distribution point DER"))
        run {
            // We should also be able to find the distribution point extensions bytes from
            // an owned representation of the CRL.
            val ownedCrl = crl1.toOwned().unwrap()
            check(ownedCrl.issuingDistributionPoint != null)
        }
        val crlIssuingDp1 = IssuingDistributionPoint.fromDer(Input.from(crlIssuingDp.asSliceLessSafe())).expect("failed to parse issuing distribution point DER")
        // We don't expect any of the bool fields to have been set true.
        check(!crlIssuingDp1.onlyContainsUserCerts)
        check(!crlIssuingDp1.onlyContainsCaCerts)
        check(!crlIssuingDp1.indirectCrl)
        // Since the issuing distribution point doesn't specify the optional onlySomeReasons field,
        // we shouldn't find that it was parsed.
        check(crlIssuingDp1.onlySomeReasons == null)
        // We should find the expected URI distribution point name.
        val dpName = (crlIssuingDp1.names().expect("failed to parse distribution point names") ?: error("missing distribution point name"))
        val uri =
            Vec.from((when (dpName) {
                DistributionPointName.NameRelativeToCrlIssuer -> {
                    error("unexpected relative dp name")
                }
                is DistributionPointName.FullName -> {
                    val (generalNames) = dpName
                    generalNames.map({ generalName -> when {
                        generalName is Result.Ok && generalName.okValue() is GeneralName.UniformResourceIdentifier -> {
                            val okValueVal = generalName.okValue()
                            val (uri) = okValueVal as GeneralName.UniformResourceIdentifier
                            uri.asSliceLessSafe()
                        }
                        else -> error("unexpected general name type")
                    } })
                }
            }).toList())
        val expected = listOf(("http://crl.trustcor.ca/sub/dv-ssl-rsa-s-0.crl").encodeToByteArray().map { it.toUByte() })
        check(uri == expected)
    }

    @kotlin.test.Test
    public fun testIssuingDistributionPointOnlyUserCerts() {
        val crl = Base64.decode("MIIBJDCBzAIBATAKBggqhkjOPQQDAjBHMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMRgwFgYDVQQKDA9vbmx5X3VzZXJfY2VydHMXDTg2MTIyMzAxNTkxMVoXDTg2MTIyMzAyMDAxMVqgVDBSMB0GA1UdFAQWAhR+IWv1Ph2ATDuYjaLVTVNBZBmhlDAxBgNVHRwBAf8EJzAloCCgHoYcaHR0cDovL2V4YW1wbGUuY29tL2NybC4xLmRlcoEB/zAKBggqhkjOPQQDAgNHADBEAiALHcjGrnSzkmGySGAiaekcS9qtUa7mIFFtLa5xFrVjVwIgd9gMykuHp1taMaSZBR4p/+QNdeR2cGQhH+SrqsgSQuo=").map { it.toUByte() }
        val crl1 = BorrowedCertRevocationList.fromDer(crl).unwrap()
        // We should be able to parse the issuing distribution point extension.
        val crlIssuingDp = (crl1.issuingDistributionPoint ?: error("missing crl distribution point DER"))
        val crlIssuingDp1 = IssuingDistributionPoint.fromDer(crlIssuingDp).expect("failed to parse issuing distribution point DER")
        // We should find the expected bool state.
        check(crlIssuingDp1.onlyContainsUserCerts)
        // The IDP shouldn't be considered authoritative for a CA Cert.
        val ee = CertificateDer.from(Base64.decode("MIICTjCCAfWgAwIBAgIUQXlGeNAhXQ7GriksZHsP2N6NjNcwCgYIKoZIzj0EAwIwPTEbMBkGA1UEAwwSaXNzdWVyLmV4YW1wbGUuY29tMR4wHAYDVQQKDBVpbnQuYS5ub19jcmxfa3VfY2hhaW4wHhcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWjA1MRkwFwYDVQQDDBB0ZXN0LmV4YW1wbGUuY29tMRgwFgYDVQQKDA9ub19jcmxfa3VfY2hhaW4wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDb/JIuw8xKqBrIwuGjdVPQvHDlIwNuGH7eq2eP8MEl/YLDn4Ft2zs2bP/jyndBIjbVMuRQFrnB4+x4NmvWPYY9HArXisUkFxx1I1xHa6J6OUvo8fwDs4RusWkIITzwACKzHL6LiuY2ey+pevforQpdyVMtSPWI6KTJk5DJ4kQ845I6nR/EfCp9gMrUqPh2EghV+rHVp4c4dRP0GwVjciHddXIFtQltJhZu1uFYo33Dnw4v7nSaOxAz2CipD3XjrGxwd8mrd250ZmRBGaWICERZSai4YzHfy2MQGKVNrzIR7kRyTXwVDexf4Bv8EmIgmZ3mc2xbwcV/Npn/tt2QY1OrAgMBAAGjEDAOMAwGA1UdEwEB/wQCMAAwCgYIKoZIzj0EAwIDRwAwRAIgYtpGmAdIju8WVUR7/a7XrZnhW0kweEs2oISht5gJKnMCIB+B+c66MCYvDQlyyReeCh+uVK3k1KbIyHYOeTUuBujb").map { it.toUByte() })
        val ee1 = EndEntityCert.tryFrom(ee).unwrap()
        val ca = Base64.decode("MIIBnzCCAUWgAwIBAgIUBNYhHlHBzRXy4Dnu3wkgCzC+GDQwCgYIKoZIzj0EAwIwPTEbMBkGA1UEAwwSaXNzdWVyLmV4YW1wbGUuY29tMR4wHAYDVQQKDBVpbnQuYi5ub19jcmxfa3VfY2hhaW4wHhcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWjA9MRswGQYDVQQDDBJpc3N1ZXIuZXhhbXBsZS5jb20xHjAcBgNVBAoMFWludC5hLm5vX2NybF9rdV9jaGFpbjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDVppHMoOiJ887SUdS0TTWOUTkdDOvXSihr9hK8gYuvmsp/MOW/Eag7FrH7ZWQK7qEsj19mauCi66QvNWspKI8CjIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgKEMAoGCCqGSM49BAMCA0gAMEUCIEqT9njGCOsebl7baRln1GsY36ROXmILMuq3HY4txR7FAiEA1WDaBoZTaEaxCCQU7pltcps8ExfciAlxCsmsKRUjKV0=").map { it.toUByte() }
        val ca1 = Cert.fromDer(Input.from(ca)).unwrap()
        val path = PartialPath.new(ee1)
        path.push(ca1).unwrap()
        check(!crlIssuingDp1.authoritativeFor(path.node()))
    }

    @kotlin.test.Test
    public fun testIssuingDistributionPointOnlyCaCerts() {
        val crl = Base64.decode("MIIBIzCBygIBATAKBggqhkjOPQQDAjBFMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMRYwFAYDVQQKDA1vbmx5X2NhX2NlcnRzFw04NjEyMjMwMTU5MTFaFw04NjEyMjMwMjAwMTFaoFQwUjAdBgNVHRQEFgIUPbkmxm6XR9tZ+5fmhpcnIZX4lQYwMQYDVR0cAQH/BCcwJaAgoB6GHGh0dHA6Ly9leGFtcGxlLmNvbS9jcmwuMS5kZXKCAf8wCgYIKoZIzj0EAwIDSAAwRQIgWjPLXkzVsnk1yxuDtwYsTBhA5p/8+QW7OG7kkXbtxiMCIQD8ljTk9BpWgwWlh/uiwR5zkcCwoRmbAh1UDMaipQS7nA==").map { it.toUByte() }
        val crl1 = BorrowedCertRevocationList.fromDer(crl).unwrap()
        // We should be able to parse the issuing distribution point extension.
        val crlIssuingDp = (crl1.issuingDistributionPoint ?: error("missing crl distribution point DER"))
        val crlIssuingDp1 = IssuingDistributionPoint.fromDer(crlIssuingDp).expect("failed to parse issuing distribution point DER")
        // We should find the expected bool state.
        check(crlIssuingDp1.onlyContainsCaCerts)
        // The IDP shouldn't be considered authoritative for an EE Cert.
        val ee = CertificateDer.from(Base64.decode("MIICTjCCAfWgAwIBAgIUQXlGeNAhXQ7GriksZHsP2N6NjNcwCgYIKoZIzj0EAwIwPTEbMBkGA1UEAwwSaXNzdWVyLmV4YW1wbGUuY29tMR4wHAYDVQQKDBVpbnQuYS5ub19jcmxfa3VfY2hhaW4wHhcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWjA1MRkwFwYDVQQDDBB0ZXN0LmV4YW1wbGUuY29tMRgwFgYDVQQKDA9ub19jcmxfa3VfY2hhaW4wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDb/JIuw8xKqBrIwuGjdVPQvHDlIwNuGH7eq2eP8MEl/YLDn4Ft2zs2bP/jyndBIjbVMuRQFrnB4+x4NmvWPYY9HArXisUkFxx1I1xHa6J6OUvo8fwDs4RusWkIITzwACKzHL6LiuY2ey+pevforQpdyVMtSPWI6KTJk5DJ4kQ845I6nR/EfCp9gMrUqPh2EghV+rHVp4c4dRP0GwVjciHddXIFtQltJhZu1uFYo33Dnw4v7nSaOxAz2CipD3XjrGxwd8mrd250ZmRBGaWICERZSai4YzHfy2MQGKVNrzIR7kRyTXwVDexf4Bv8EmIgmZ3mc2xbwcV/Npn/tt2QY1OrAgMBAAGjEDAOMAwGA1UdEwEB/wQCMAAwCgYIKoZIzj0EAwIDRwAwRAIgYtpGmAdIju8WVUR7/a7XrZnhW0kweEs2oISht5gJKnMCIB+B+c66MCYvDQlyyReeCh+uVK3k1KbIyHYOeTUuBujb").map { it.toUByte() })
        val ee1 = EndEntityCert.tryFrom(ee).unwrap()
        val path = PartialPath.new(ee1)
        check(!crlIssuingDp1.authoritativeFor(path.node()))
    }

    @kotlin.test.Test
    public fun testIssuingDistributionPointIndirect() {
        val crl = Base64.decode("MIIBIjCByQIBATAKBggqhkjOPQQDAjBEMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMRUwEwYDVQQKDAxpbmRpcmVjdF9jcmwXDTg2MTIyMzAxNTkxMVoXDTg2MTIyMzAyMDAxMVqgVDBSMB0GA1UdFAQWAhRdgpz/K+s4A26x5JY+E6jzV6UxOTAxBgNVHRwBAf8EJzAloCCgHoYcaHR0cDovL2V4YW1wbGUuY29tL2NybC4xLmRlcoQB/zAKBggqhkjOPQQDAgNIADBFAiEA5zGRdASKh7Ox+D5diDAoTvwftvYXdoob7RMA/2xJOOoCIEYPUVcHVoPkZ4BuR1h1DLs/JTZH/MCHbj2b/CcjnEnL").map { it.toUByte() }
        // We should encounter an error parsing a CRL with an IDP extension that indicates it's an
        // indirect CRL.
        val result = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            result is Result.Err && result.errValue() == Error.UnsupportedIndirectCrl -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun testIssuingDistributionOnlyAttributeCerts() {
        val crl = Base64.decode("MIIBKTCB0QIBATAKBggqhkjOPQQDAjBMMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMR0wGwYDVQQKDBRvbmx5X2F0dHJpYnV0ZV9jZXJ0cxcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWqBUMFIwHQYDVR0UBBYCFHA+nyL3zABlKT+eC2M5L6Im1O7wMDEGA1UdHAEB/wQnMCWgIKAehhxodHRwOi8vZXhhbXBsZS5jb20vY3JsLjEuZGVyhQH/MAoGCCqGSM49BAMCA0cAMEQCIB3ODgSMoLd+dSIOohRiLLgUt8yT0xCzJroQVJIxfrg9AiBnNNF/r9av9ipUXmuRACV6zdNgy7Zi2yPhcfb8wNg3rg==").map { it.toUByte() }
        // We should find an error when we parse a CRL with an IDP extension that indicates it only
        // contains attribute certs.
        val result = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            result is Result.Err && result.errValue() == Error.MalformedExtensions -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun testIssuingDistributionOnlySomeReasons() {
        val crl = Base64.decode("MIIBJzCBzwIBATAKBggqhkjOPQQDAjBJMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMRowGAYDVQQKDBFvbmx5X3NvbWVfcmVhc29ucxcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWqBVMFMwHQYDVR0UBBYCFCFjmokGQ/0nSwnGzip0cN2FVc9WMDIGA1UdHAEB/wQoMCagIKAehhxodHRwOi8vZXhhbXBsZS5jb20vY3JsLjEuZGVygwIEUDAKBggqhkjOPQQDAgNHADBEAiAWTTa8n3OZl72znSgwhzYgzrlN2qcufjuLSKxDdNduoQIgWPKaqKrsXO4HZV/mG/vmDMTw3ZyoqSCIng8EborasgE=").map { it.toUByte() }
        // We should encounter an error parsing a CRL with an IDP extension that indicates it's
        // partitioned by revocation reason.
        val result = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            result is Result.Err && result.errValue() == Error.UnsupportedRevocationReasonsPartitioning -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun testIssuingDistributionInvalidBool() {
        // Created w/
        // ascii2der -i tests/crls/crl.idp.invalid.bool.der.txt -o tests/crls/crl.idp.invalid.bool.der
        val crl = Base64.decode("MIIBIjCBygIBATAKBggqhkjOPQQDAjBFMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMRYwFAYDVQQKDA1vbmx5X2NhX2NlcnRzFw04NjEyMjMwMTU5MTFaFw04NjEyMjMwMjAwMTFaoFQwUjAdBgNVHRQEFgIUGn1cV8GqOZII+OJBl95u+TYarwcwMQYDVR0cAQH/BCcwJaAgoB6GHGh0dHA6Ly9leGFtcGxlLmNvbS9jcmwuMS5kZXKCAaswCgYIKoZIzj0EAwIDRwAwRAIgaqaAqIBfOQJUBGS5Pkvh9NqoGCDvksqGAGFEOmyzfpECIDKfj8+Y/uRBcHq/eqP2hpn/XNSKt8Ewq4083S5a8Oaj").map { it.toUByte() }
        // We should encounter an error parsing a CRL with an IDP extension with an invalid encoded boolean.
        val result = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            result is Result.Err && result.errValue() == Error.BadDer -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun testIssuingDistributionExplicitFalseBool() {
        // Created w/
        // ascii2der -i tests/crls/crl.idp.explicit.false.bool.der.txt -o tests/crls/crl.idp.explicit.false.bool.der
        val crl = Base64.decode("MIIBJTCBzAIBATAKBggqhkjOPQQDAjBHMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMRgwFgYDVQQKDA9vbmx5X3VzZXJfY2VydHMXDTg2MTIyMzAxNTkxMVoXDTg2MTIyMzAyMDAxMVqgVDBSMB0GA1UdFAQWAhRhH3QDGHpNUK1ksbEC5ColBrKeejAxBgNVHRwBAf8EJzAloCCgHoYcaHR0cDovL2V4YW1wbGUuY29tL2NybC4xLmRlcoEBADAKBggqhkjOPQQDAgNIADBFAiEAoOZ7Zn7UZz8+kCrD+r2LJ+l327Lq9xNi0faHmjFF18gCIBDN6hbFWKszRpIxhMSmr5aY3snpUtcjvNsCvbkbac4R").map { it.toUByte() }
        val crl1 = BorrowedCertRevocationList.fromDer(crl).unwrap()
        // We should be able to parse the issuing distribution point extension.
        val crlIssuingDp = (crl1.issuingDistributionPoint ?: error("missing crl distribution point DER"))
        check(IssuingDistributionPoint.fromDer(crlIssuingDp).isOk())
    }

    @kotlin.test.Test
    public fun testIssuingDistributionUnknownTag() {
        // Created w/
        // ascii2der -i tests/crls/crl.idp.unknown.tag.der.txt -o tests/crls/crl.idp.unknown.tag.der
        val crl = Base64.decode("MIIBJTCBzAIBATAKBggqhkjOPQQDAjBHMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMRgwFgYDVQQKDA9vbmx5X3VzZXJfY2VydHMXDTg2MTIyMzAxNTkxMVoXDTg2MTIyMzAyMDAxMVqgVDBSMB0GA1UdFAQWAhRhH3QDGHpNUK1ksbEC5ColBrKeejAxBgNVHRwBAf8EJzAloCCgHoYcaHR0cDovL2V4YW1wbGUuY29tL2NybC4xLmRlcokB/zAKBggqhkjOPQQDAgNIADBFAiEAoOZ7Zn7UZz8+kCrD+r2LJ+l327Lq9xNi0faHmjFF18gCIBDN6hbFWKszRpIxhMSmr5aY3snpUtcjvNsCvbkbac4R").map { it.toUByte() }
        // We should encounter an error parsing a CRL with an invalid IDP extension.
        val result = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            result is Result.Err && result.errValue() == Error.BadDer -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun testIssuingDistributionInvalidName() {
        // Created w/
        // ascii2der -i tests/crls/crl.idp.invalid.name.der.txt -o tests/crls/crl.idp.invalid.name.der
        val crl = Base64.decode("MIIBJTCBzAIBATAKBggqhkjOPQQDAjBHMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMRgwFgYDVQQKDA9vbmx5X3VzZXJfY2VydHMXDTg2MTIyMzAxNTkxMVoXDTg2MTIyMzAyMDAxMVqgVDBSMB0GA1UdFAQWAhRhH3QDGHpNUK1ksbEC5ColBrKeejAxBgNVHRwBAf8EJzAloCCoHoYcaHR0cDovL2V4YW1wbGUuY29tL2NybC4xLmRlcoEB/zAKBggqhkjOPQQDAgNIADBFAiEAoOZ7Zn7UZz8+kCrD+r2LJ+l327Lq9xNi0faHmjFF18gCIBDN6hbFWKszRpIxhMSmr5aY3snpUtcjvNsCvbkbac4R").map { it.toUByte() }
        // We should encounter an error parsing a CRL with an invalid issuing distribution point name.
        val result = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            result is Result.Err && result.errValue() == Error.MalformedExtensions -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun testIssuingDistributionRelativeName() {
        val crl = Base64.decode("MIIBIDCBxwIBATAKBggqhkjOPQQDAjBPMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMSAwHgYDVQQKDBduYW1lX3JlbGF0aXZlX3RvX2lzc3VlchcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWqBHMEUwHQYDVR0UBBYCFB9zFfzs/CpVhQ8i95PXcWktRF5kMCQGA1UdHAEB/wQaMBigFqEUMBIGA1UEAwwLZXhhbXBsZS5jb20wCgYIKoZIzj0EAwIDSAAwRQIhAJwE6aTHA0bjUIkH996jbt3RDzLbLlGJTYs/rw8j2EhRAiAHQHupkwJY/yZoc/P+bW3H2kuidIiSQQfOn8hET/G2cA==").map { it.toUByte() }
        // We should encounter an error parsing a CRL with an issuing distribution point extension
        // that has a distribution point name relative to an issuer.
        val result = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            result is Result.Err && result.errValue() == Error.UnsupportedCrlIssuingDistributionPoint -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun testIssuingDistributionNoName() {
        val crl = Base64.decode("MIIBDjCBtQIBATAKBggqhkjOPQQDAjBSMSswKQYDVQQDDCJjcmwtZGlzdHJpYi1wb2ludC10ZXN0LmV4YW1wbGUuY29tMSMwIQYDVQQKDBpub19kaXN0cmlidXRpb25fcG9pbnRfbmFtZRcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWqAyMDAwHQYDVR0UBBYCFFol4ohDHzAub9aDOPFcpbS6AEWsMA8GA1UdHAEB/wQFMAOBAf8wCgYIKoZIzj0EAwIDSAAwRQIgHqLgE1EpWFWYFeMrlAYHhzT57qPd5STGzkFbiD7z7h0CIQCHECzNIkJGFro3UJwznzCNzqT+XgrjNSln4N9hFKeSvQ==").map { it.toUByte() }
        // We should encounter an error parsing a CRL with an issuing distribution point extension
        // that has no distribution point name.
        val result = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            result is Result.Err && result.errValue() == Error.UnsupportedCrlIssuingDistributionPoint -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun revocationReasons() {
        // Test that we can convert the allowed u8 revocation reason code values into the expected
        // revocation reason variant.
        val testcases: Vec<Pair<UByte, RevocationReason>, Global> = Vec.from(listOf(Pair(0u.toUByte(), RevocationReason.Unspecified), Pair(1u.toUByte(), RevocationReason.KeyCompromise), Pair(2u.toUByte(), RevocationReason.CaCompromise), Pair(3u.toUByte(), RevocationReason.AffiliationChanged), Pair(4u.toUByte(), RevocationReason.Superseded), Pair(5u.toUByte(), RevocationReason.CessationOfOperation), Pair(6u.toUByte(), RevocationReason.CertificateHold), Pair(8u.toUByte(), RevocationReason.RemoveFromCrl), Pair(9u.toUByte(), RevocationReason.PrivilegeWithdrawn), Pair(10u.toUByte(), RevocationReason.AaCompromise)), NativeHandleTypeLayout<Pair<UByte, RevocationReason>>())
        for (tc in ArrayDeque(testcases.asSlice())) {
            val (id, expected) = tc
            val actual = UByte.tryInto(id).expect("unexpected reason code conversion error")
            check(actual == expected)
            run {
                // revocation reasons should be Debug.
                println("$actual")
            }
        }
        // Unsupported/unknown revocation reason codes should produce an error.
        val res = UByte.tryInto(7)
        check(when {
            res is Result.Err && res.errValue() == Error.UnsupportedRevocationReason -> true
            else -> false
        })
        // The iterator should produce all possible revocation reason variants.
        val expected1 = Vec.from(testcases.map({ (_, reason) -> reason }).toList(), NativeHandleTypeLayout<RevocationReason>())
        val actual1 = Vec.from(RevocationReason.iter().asSequence().toList(), NativeHandleTypeLayout<RevocationReason>())
        check(actual1 == expected1)
    }

    // redundant clone, cloneOnCopy allowed to verify derived traits.
    @kotlin.test.Test
    public fun testDerivedTraits() {
        val crl = BorrowedCertRevocationList.fromDer(Base64.decode("MIIBmDCCAR8CAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }).unwrap()
        println("$crl")
        // BorrowedCertRevocationList should be debug.
        val ownedCrl = crl.toOwned().unwrap()
        println("$ownedCrl")
        // OwnedCertRevocationList should be debug.
        ownedCrl.clone()
        // OwnedCertRevocationList should be clone.
        val revokedCerts = crl.intoIter()
        println("$revokedCerts")
        // RevokedCert should be debug.
        val revokedCert = revokedCerts.next()!!.unwrap()
        println("$revokedCert")
        // BorrowedRevokedCert should be debug.
        val ownedRevokedCert = revokedCert.toOwned()
        println("$ownedRevokedCert")
        // OwnedRevokedCert should be debug.
        ownedRevokedCert.clone()
        // OwnedRevokedCert should be clone.
    }

    @kotlin.test.Test
    public fun testEnumConversions() {
        val crl = Base64.decode("MIIBGDCBvwIBATAKBggqhkjOPQQDAjA2MRswGQYDVQQDDBJpc3N1ZXIuZXhhbXBsZS5jb20xFzAVBgNVBAoMDmludC5hLmt1X2NoYWluFw04NjEyMjMwMTU5MTFaFw04NjEyMjMwMjAwMTFaMDUwMwIUDETQz1bi9Dko4/VaBFGPZmr+cDEXDTg2MTIyMzAxNTkxMVowDDAKBgNVHRUEAwoBAaAhMB8wHQYDVR0UBBYCFE4eaYJJh8uEAy2EwMWMuzDzKU+8MAoGCCqGSM49BAMCA0gAMEUCIQDEL7CkDY+2P+T4VHJdxe7H4bJSeAYaYd37kq5D3sGpOwIgDtbyEao0vzaqLQEfjQjAPTpU5CsJO01Uv8tMNG4OUqk=").map { it.toUByte() }
        val borrowedCrl = BorrowedCertRevocationList.fromDer(crl).unwrap()
        val ownedCrl = borrowedCrl.toOwned().unwrap()
        // It should be possible to convert a BorrowedCertRevocationList to a CertRevocationList.
        CertRevocationList.from(borrowedCrl)
        // And similar for an OwnedCertRevocationList.
        CertRevocationList.from(ownedCrl)
    }

    @kotlin.test.Test
    public fun testCrlAuthoritativeIssuerMismatch() {
        val crl = Base64.decode("MIIBmDCCAR8CAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val crl1 = CertRevocationList.from(BorrowedCertRevocationList.fromDer(crl).unwrap())
        val ee = CertificateDer.from(Base64.decode("MIICRjCCAe2gAwIBAgIUDJLanaWt05jC0NF4n3wcWSVxk44wCgYIKoZIzj0EAwIwOTEbMBkGA1UEAwwSaXNzdWVyLmV4YW1wbGUuY29tMRowGAYDVQQKDBFpbnQuYS5ub19rdV9jaGFpbjAeFw04NjEyMjMwMTU5MTFaFw04NjEyMjMwMjAwMTFaMDExGTAXBgNVBAMMEHRlc3QuZXhhbXBsZS5jb20xFDASBgNVBAoMC25vX2t1X2NoYWluMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlclNrONwGZfvNTgo5LpFEtsnAoHrCgRC8vmd729UB4Q5v8ljSEbv1qRJl+TKkAkv11UfAj3UaZzVbQUqMMksx8TxUVI7lmTQcQWeMjMKlZ+dB3JgD2u1d+2x0KBXPQM5vFAjqlA4ji4CkWw6v84UBXP64rcV2fN+Yz2JwgRB1aUK7vJACxeofZHyNzyjkJUeJ/u5aOXhJyGF/H70cHY3Ovg6vxAmp3XzN/gD4VoysCC6jK/CmxmYDkKuAod3EA9vHpVsZ1HRcxbgewnDoMEBb5AJHCwccDTOs7aby2gCvPlagVX9OdPoZxShS4sUFnr5ss3dvnkBXb+24/a4lLZtSQIDAQABoxAwDjAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMCA0cAMEQCIDmAMLsNXBdpLbIpAJgHEHICVrgSlSgwIG/od0AxiXnTAiBzJHDbciNprla8MTo4eVb2ej0u6Y+uF7njp7PVkokOXA==").map { it.toUByte() })
        val ee1 = EndEntityCert.tryFrom(ee).unwrap()
        val path = PartialPath.new(ee1)
        // The CRL should not be authoritative for an EE issued by a different issuer.
        check(!crl1.authoritative(path.node()))
    }

    @kotlin.test.Test
    public fun testCrlAuthoritativeNoIdpNoCertDp() {
        val crl = Base64.decode("MIIBGDCBvwIBATAKBggqhkjOPQQDAjA2MRswGQYDVQQDDBJpc3N1ZXIuZXhhbXBsZS5jb20xFzAVBgNVBAoMDmludC5hLmt1X2NoYWluFw04NjEyMjMwMTU5MTFaFw04NjEyMjMwMjAwMTFaMDUwMwIUDETQz1bi9Dko4/VaBFGPZmr+cDEXDTg2MTIyMzAxNTkxMVowDDAKBgNVHRUEAwoBAaAhMB8wHQYDVR0UBBYCFE4eaYJJh8uEAy2EwMWMuzDzKU+8MAoGCCqGSM49BAMCA0gAMEUCIQDEL7CkDY+2P+T4VHJdxe7H4bJSeAYaYd37kq5D3sGpOwIgDtbyEao0vzaqLQEfjQjAPTpU5CsJO01Uv8tMNG4OUqk=").map { it.toUByte() }
        val crl1 = CertRevocationList.from(BorrowedCertRevocationList.fromDer(crl).unwrap())
        val ee = CertificateDer.from(Base64.decode("MIICQDCCAeegAwIBAgIUDETQz1bi9Dko4/VaBFGPZmr+cDEwCgYIKoZIzj0EAwIwNjEbMBkGA1UEAwwSaXNzdWVyLmV4YW1wbGUuY29tMRcwFQYDVQQKDA5pbnQuYS5rdV9jaGFpbjAeFw04NjEyMjMwMTU5MTFaFw04NjEyMjMwMjAwMTFaMC4xGTAXBgNVBAMMEHRlc3QuZXhhbXBsZS5jb20xETAPBgNVBAoMCGt1X2NoYWluMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzqN7BoDUCDNBbiL2o9M1EdUWM/qB6bo9wZUWLjetPTjpADX03Q6rieLU286JKn+9KlD+TJFYD/41CEsqvuJpD/L3Equ/xo+3GYHLA1v0Srej2dNxmop1m9x/7bcLSGIqhpP5p0xxsIS0XmJKH8gTigvwdtpSzLHvd99Ps6rR3xwQW/qteAJNtuQyzC2frtgf71Z5cysZzv3xhor4cfRMmX/nidlKEltZ3izgQQRkWyE4tJWnvzlmDHT4WgcvXdBqyAwjn9DVr5wgK5/mUf2kriKClDvW/vIpXnIyZgMVTacybOze+wfpIeWLNTzEI0Rdcpy/nCXzmtBRzAszw8ZrcwIDAQABoxAwDjAMBgNVHRMBAf8EAjAAMAoGCCqGSM49BAMCA0cAMEQCID17nzRn7Zc9nq4QiSIWTG0ikiXrnrjc1zwb8Yryz9oNAiAAjl3mEHfyPq+zPXRVh5vMQZ2NLjPhItxTT2gUHOKqWw==").map { it.toUByte() })
        val ee1 = EndEntityCert.tryFrom(ee).unwrap()
        val path = PartialPath.new(ee1)
        // The CRL should be considered authoritative, the issuers match, the CRL has no IDP and the
        // cert has no CRL DPs.
        check(crl1.authoritative(path.node()))
    }

    @kotlin.test.Test
    public fun testCrlExpired() {
        val crl = Base64.decode("MIIBmDCCAR8CAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val crl1 = CertRevocationList.from(BorrowedCertRevocationList.fromDer(crl).unwrap())
        // Friday, February 2, 2024 8:26:19 PM GMT
        val time = UnixTime.sinceUnixEpoch(Duration.fromSecs(1706905579uL))
        check(run {
            val matchVal = crl1.checkExpiration(time)
            when {
                matchVal is Result.Err && matchVal.errValue() is Error.CrlExpired -> true
                else -> false
            }
        })
    }

    @kotlin.test.Test
    public fun testCrlNotExpired() {
        val crl = Base64.decode("MIIBmDCCAR8CAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val crl1 = CertRevocationList.from(BorrowedCertRevocationList.fromDer(crl).unwrap())
        // Wednesday, October 19, 2022 8:12:06 PM GMT
        val expirationTime = 1666210326
        val time = UnixTime.sinceUnixEpoch(Duration.fromSecs(expirationTime - 1000uL))
        check(run {
            val matchVal = crl1.checkExpiration(time)
            when (matchVal) { is Result.Ok<*, *> -> {
                true
            }; is Result.Err<*, *> -> {
                false
            } }
        })
    }

    @kotlin.test.Test
    public fun testConstructOwnedCrl() {
        // It should be possible to construct an owned CRL directly from DER without needing
        // to build a borrowed representation first.
        val crl = Base64.decode("MIIBGDCBvwIBATAKBggqhkjOPQQDAjA2MRswGQYDVQQDDBJpc3N1ZXIuZXhhbXBsZS5jb20xFzAVBgNVBAoMDmludC5hLmt1X2NoYWluFw04NjEyMjMwMTU5MTFaFw04NjEyMjMwMjAwMTFaMDUwMwIUDETQz1bi9Dko4/VaBFGPZmr+cDEXDTg2MTIyMzAxNTkxMVowDDAKBgNVHRUEAwoBAaAhMB8wHQYDVR0UBBYCFE4eaYJJh8uEAy2EwMWMuzDzKU+8MAoGCCqGSM49BAMCA0gAMEUCIQDEL7CkDY+2P+T4VHJdxe7H4bJSeAYaYd37kq5D3sGpOwIgDtbyEao0vzaqLQEfjQjAPTpU5CsJO01Uv8tMNG4OUqk=").map { it.toUByte() }
        check(OwnedCertRevocationList.fromDer(crl).isOk())
    }

    @kotlin.test.Test
    public fun testCrlIssuingDistributionPointIllegalBitString() {
        val crl =
            listOf(
                0x30,
                0x65,
                0x30,
                0x50,
                0x02,
                0x01,
                0x01,
                0x30,
                0x0d,
                0x06,
                0x09,
                0x2a,
                0x86,
                0x48,
                0x86,
                0xf7,
                0x0d,
                0x01,
                0x01,
                0x0b,
                0x05,
                0x00,
                0x30,
                0x0c,
                0x31,
                0x0a,
                0x30,
                0x08,
                0x06,
                0x03,
                0x55,
                0x04,
                0x03,
                0x13,
                0x01,
                0x41,
                0x17,
                0x0d,
                0x32,
                0x30,
                0x30,
                0x31,
                0x30,
                0x31,
                0x30,
                0x30,
                0x30,
                0x30,
                0x30,
                0x30,
                0x5a,
                0x17,
                0x0d,
                0x32,
                0x31,
                0x30,
                0x31,
                0x30,
                0x31,
                0x30,
                0x30,
                0x30,
                0x30,
                0x30,
                0x30,
                0x5a,
                0xa0,
                0x10,
                0x30,
                0x0e,
                0x30,
                0x0c,
                0x06,
                0x03,
                0x55,
                0x1d,
                0x1c,
                0x04,
                0x05,
                0x30,
                0x03,
                0x83,
                0x01,
                0x00,
                0x30,
                0x0d,
                0x06,
                0x09,
                0x2a,
                0x86,
                0x48,
                0x86,
                0xf7,
                0x0d,
                0x01,
                0x01,
                0x0b,
                0x05,
                0x00,
                0x03,
                0x02,
                0x00,
                0x00,
            )
        check((BorrowedCertRevocationList.fromDer(crl).err()).rustEquals(Error.UnsupportedRevocationReasonsPartitioning))
    }
}
