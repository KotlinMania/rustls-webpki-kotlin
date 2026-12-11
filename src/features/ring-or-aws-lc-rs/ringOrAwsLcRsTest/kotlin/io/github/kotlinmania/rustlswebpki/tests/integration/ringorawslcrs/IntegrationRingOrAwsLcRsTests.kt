// port-lint: tests tests/integration.rs
package io.github.kotlinmania.rustlswebpki.tests.integration.ringorawslcrs

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.alloc.vec.new
import io.github.kotlinmania.rustlang.core.mem.NativeHandleTypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.time.Duration
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.rustlswebpki.ALL_VERIFICATION_ALGS
import io.github.kotlinmania.rustlswebpki.endentity.EndEntityCert
import io.github.kotlinmania.rustlswebpki.sct.LogIdAndTimestamp
import io.github.kotlinmania.rustlswebpki.trustanchor.anchorFromTrustedCert
import io.github.kotlinmania.rustlswebpki.verifycert.KeyUsage
import kotlin.io.encoding.Base64

internal fun expectCertDnsNames(certDer: List<UByte>, expectedNames: Iterable<String>) {
    val der = CertificateDer.from(certDer)
    val cert = EndEntityCert.tryFrom(der).expect("should parse end entity certificate correctly")
    check(cert.validDnsNames().eq(expectedNames))
}

internal fun expectCertUriNames(certDer: List<UByte>, expectedUris: Iterable<String>) {
    val der = CertificateDer.from(certDer)
    val cert = EndEntityCert.tryFrom(der).expect("should parse end entity certificate correctly")
    check(cert.validUriNames().eq(expectedUris))
}

public class IntegrationRingOrAwsLcRsTests {
    @kotlin.test.Test
    public fun ed25519() {
        val ee = CertificateDer.from(Base64.decode("MIIB3zCCAZGgAwIBAgICEAAwBQYDK2VwMFkxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQxEjAQBgNVBAMMCVJPT1QgVEVTVDAeFw0xOTAxMTMwNzAzNTJaFw0yMTEwMDgwNzAzNTJaMFsxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQxFDASBgNVBAMMC0NMSUVOVCBURVNUMCowBQYDK2VwAyEA/loeNmwXJ1vxWB46DuZWKY2eGz/TP5ZG778Ea8c9R1yjezB5MAkGA1UdEwQCMAAwLAYJYIZIAYb4QgENBB8WHU9wZW5TU0wgR2VuZXJhdGVkIENlcnRpZmljYXRlMB0GA1UdDgQWBBRNncldgP+CVdY4HTABu0LZgMMQ4jAfBgNVHSMEGDAWgBRcJO1YTgmlmqJlt5byYyeTMmneDTAFBgMrZXADQQC7pCoeWXocBE6c17B4AoDCHmVVTIt0k8LiVai4dpqMkvnCjIaz5jUmhqqGL2DJJMlmR+HVM7LAWkL8hwL6J6gA").map { it.toUByte() })
        val ca = CertificateDer.from(Base64.decode("MIIBxzCCAXmgAwIBAgIUKXb98ixpeWZvrjbwgw3vcVb3sRswBQYDK2VwMFkxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQxEjAQBgNVBAMMCVJPT1QgVEVTVDAeFw0xOTAxMTMwNjM1MTdaFw00NjA1MzAwNjM1MTdaMFkxCzAJBgNVBAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQxEjAQBgNVBAMMCVJPT1QgVEVTVDAqMAUGAytlcAMhAFhWj/AVmdJmiphK5Lemcj7Sh+ZN1D85BZHq7Iw2Z9SQo1MwUTAdBgNVHQ4EFgQUXCTtWE4JpZqiZbeW8mMnkzJp3g0wHwYDVR0jBBgwFoAUXCTtWE4JpZqiZbeW8mMnkzJp3g0wDwYDVR0TAQH/BAUwAwEB/zAFBgMrZXADQQA5fB7DoLGDDMsRdhKWZ/D3MH/wg0cPoTw3wR9jkmk/DHnPKymaj0h31xRNNYHCtwVqaf9Y0AGBLooAa3Woy88A").map { it.toUByte() })
        val anchors = listOf(anchorFromTrustedCert(ca).unwrap())
        val time = UnixTime.sinceUnixEpoch(Duration.fromSecs(1547363522uL))
        // 2019-01-13T07:12:02Z
        val cert = EndEntityCert.tryFrom(ee).unwrap()
        check(cert.verifyForUsage(ALL_VERIFICATION_ALGS, anchors, listOf(), time, KeyUsage.serverAuth(), null, null).isOk())
    }

    @kotlin.test.Test
    public fun readRootWithZeroSerial() {
        val ca = CertificateDer.from(Base64.decode("MIIEADCCAuigAwIBAgIBADANBgkqhkiG9w0BAQUFADBjMQswCQYDVQQGEwJVUzEhMB8GA1UEChMYVGhlIEdvIERhZGR5IEdyb3VwLCBJbmMuMTEwLwYDVQQLEyhHbyBEYWRkeSBDbGFzcyAyIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MB4XDTA0MDYyOTE3MDYyMFoXDTM0MDYyOTE3MDYyMFowYzELMAkGA1UEBhMCVVMxITAfBgNVBAoTGFRoZSBHbyBEYWRkeSBHcm91cCwgSW5jLjExMC8GA1UECxMoR28gRGFkZHkgQ2xhc3MgMiBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTCCASAwDQYJKoZIhvcNAQEBBQADggENADCCAQgCggEBAN6d1+pXGEmhW+vXX0iG6r7d/+TvZxz0ZWizV3GgXne77ZtJ6XCAPVYYYwhv2vLM0D9/AlQiVBDYsoHUwHU9S3/Hd8M+eKsaA7Ugay9qK7HFiH7Eux6wwdhFJ2+qN1j3hybX2C32qRe3H3I2TqYXP2WYktsqbl2i/ojgC95/5Y0V4evLOtXiEqITLdiOr18SPaAIBQi2XKVlOARFmR6jYGB0xUGlcmIbYsUfb18aQr4CUWWoriMYavx4A6lNf4DD+qta/KFApMoZFv6yyO9ecw3ud72a9nmYvLEHZ6IVDd2gWMZEewo+YihfukEHU1jPEX44dMX4/7VpkI+EdOqXG68CAQOjgcAwgb0wHQYDVR0OBBYEFNLEsNKR1EwRcbNhyz2h/t2oatTjMIGNBgNVHSMEgYUwgYKAFNLEsNKR1EwRcbNhyz2h/t2oatTjoWekZTBjMQswCQYDVQQGEwJVUzEhMB8GA1UEChMYVGhlIEdvIERhZGR5IEdyb3VwLCBJbmMuMTEwLwYDVQQLEyhHbyBEYWRkeSBDbGFzcyAyIENlcnRpZmljYXRpb24gQXV0aG9yaXR5ggEAMAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQEFBQADggEBADJL87LKPpH8EsahB4yOd6AzBhRckB4Y9wimPQoZ+YeAEW5p5JYXMP80kWNyOO7MHAGjHZQopDH2esRU1/blMVgDoszOYtuURXO1v0XJJLXVggKtI3lpjbi2Tc7PTMozI+gciKqdi0FuFskg5YmezTvacPd+mSYgFFQlq25zheabIZ0KbIIOqPjCDPoQHmyW74cNxA9hi63ugyuV+I6ShHI56yDqg+2DzZduCLzrTia2cyvk0/ZM/iZx4mERdEr/VxqHD3VILs9RaRegAhJhldXRQLIQTO7ErBBDpqWeCtWVYpoNz4iCxTIM5CufReYNnyicsbkqWletNw+vHX/bvZ8=").map { it.toUByte() })
        anchorFromTrustedCert(ca).expect("godaddy cert should parse as anchor")
    }

    @kotlin.test.Test
    public fun readRootWithNegSerial() {
        val ca = CertificateDer.from(Base64.decode("MIIFVjCCBD6gAwIBAgIQ7is969Qh3hSoYqwE893EATANBgkqhkiG9w0BAQUFADCB8zELMAkGA1UEBhMCRVMxOzA5BgNVBAoTMkFnZW5jaWEgQ2F0YWxhbmEgZGUgQ2VydGlmaWNhY2lvIChOSUYgUS0wODAxMTc2LUkpMSgwJgYDVQQLEx9TZXJ2ZWlzIFB1YmxpY3MgZGUgQ2VydGlmaWNhY2lvMTUwMwYDVQQLEyxWZWdldSBodHRwczovL3d3dy5jYXRjZXJ0Lm5ldC92ZXJhcnJlbCAoYykwMzE1MDMGA1UECxMsSmVyYXJxdWlhIEVudGl0YXRzIGRlIENlcnRpZmljYWNpbyBDYXRhbGFuZXMxDzANBgNVBAMTBkVDLUFDQzAeFw0wMzAxMDcyMzAwMDBaFw0zMTAxMDcyMjU5NTlaMIHzMQswCQYDVQQGEwJFUzE7MDkGA1UEChMyQWdlbmNpYSBDYXRhbGFuYSBkZSBDZXJ0aWZpY2FjaW8gKE5JRiBRLTA4MDExNzYtSSkxKDAmBgNVBAsTH1NlcnZlaXMgUHVibGljcyBkZSBDZXJ0aWZpY2FjaW8xNTAzBgNVBAsTLFZlZ2V1IGh0dHBzOi8vd3d3LmNhdGNlcnQubmV0L3ZlcmFycmVsIChjKTAzMTUwMwYDVQQLEyxKZXJhcnF1aWEgRW50aXRhdHMgZGUgQ2VydGlmaWNhY2lvIENhdGFsYW5lczEPMA0GA1UEAxMGRUMtQUNDMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsyLHT+KXQpWIR4NA9h0X84NzJB5R85iKw5K4/0CQBXCHYMkAqbWUZRkiFRfCQ2xmRJoNBD45b6VLeqpjt4pEndljkYRm4CgPukLjbo73FCeTae6RDqNfDrHrZqJyTxIThmV6PttPB/SnCWDaOkKZx7J/sxaVHMf5NLWUhdWZXqBIoH7nF2W4onW4HvPlQn2v7fOKSGRdghST2MDk/7NQcvJ29rNdQlB50JQ+awwAvthrDk4q7D7SzIKiGGUzE3eeml0aE9jD2z3Il3rucO2n5nzbcc8tlGLfbdb1OL4/pYUKGbio2Al1QnDE6u/LDsg0qBIimAy4E5S2S+zw0JDnJwIDAQABo4HjMIHgMB0GA1UdEQQWMBSBEmVjX2FjY0BjYXRjZXJ0Lm5ldDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAdBgNVHQ4EFgQUoMOLRKo3pUW/l4Ba0fF4opvpXY0wfwYDVR0gBHgwdjB0BgsrBgEEAfV4AQMBCjBlMCwGCCsGAQUFBwIBFiBodHRwczovL3d3dy5jYXRjZXJ0Lm5ldC92ZXJhcnJlbDA1BggrBgEFBQcCAjApGidWZWdldSBodHRwczovL3d3dy5jYXRjZXJ0Lm5ldC92ZXJhcnJlbCAwDQYJKoZIhvcNAQEFBQADggEBAKBIW4IB9k1IuDlVNZyAelOZ1Vr/sXE7zDkJlF7W2u++AVtd0x7Y/X1PzaBB4DSTv8vihpw3kpBWHNzrKQXlxJ7HNd+KDM3FIUPpqojlNcAZQmNaAl6kSBg6hW/cnbw/nZzBh7h6YQjpdwt/cKt63dmXLGQehb+8dJahw3oS7AwaboMMPOhyRp/7SNVel+axofjk70YllJyJ22k4vuxcDlbHZVHlUIiIv0LVKz3l+bqeLrPK9HOSAgu+TGbrIP65y7WZf+a2E/rKS03Z7lNGBjvGTq2TWoF+bCpLagVFjPIhpDGQh2xlnJ2lYJU6Un/10asIbvPuW/mIPX64b24D5EI=").map { it.toUByte() })
        anchorFromTrustedCert(ca).expect("idcat cert should parse as anchor")
    }

    @kotlin.test.Test
    public fun listNetflixNames() {
        expectCertDnsNames(Base64.decode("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").map { it.toUByte() }, listOf(
            "account.netflix.com",
            "ca.netflix.com",
            "netflix.ca",
            "netflix.com",
            "signup.netflix.com",
            "www.netflix.ca",
            "www1.netflix.com",
            "www2.netflix.com",
            "www3.netflix.com",
            "develop-stage.netflix.com",
            "release-stage.netflix.com",
            "www.netflix.com",
        ))
    }

    @kotlin.test.Test
    public fun invalidSubjectAltNames() {
        expectCertDnsNames(Base64.decode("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").map { it.toUByte() }, listOf(
            "account.netflix.com",
            "ca.netflix.com",
            "netflix.ca",
            "netflix.com",
            "signup.netflix.com",
            "www.netflix.ca",
            "www1.netflix.com",
            "www2.netflix.com",
            "www3.netflix.com",
            "develop-stage.netflix.com",
            "release-stage.netflix.com",
        ))
    }

    @kotlin.test.Test
    public fun wildcardSubjectAlternativeNames() {
        expectCertDnsNames(Base64.decode("MIIEsDCCA5igAwIBAgIJAOfFiJZIFWLYMA0GCSqGSIb3DQEBCwUAMEUxCzAJBgNVBAYTAkFVMRMwEQYDVQQIEwpTb21lLVN0YXRlMSEwHwYDVQQKExhJbnRlcm5ldCBXaWRnaXRzIFB0eSBMdGQwHhcNMTkwNzA0MTUxNDU0WhcNMjEwNzAzMTUxNDU0WjBFMQswCQYDVQQGEwJBVTETMBEGA1UECBMKU29tZS1TdGF0ZTEhMB8GA1UEChMYSW50ZXJuZXQgV2lkZ2l0cyBQdHkgTHRkMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0BFiYCJnN7UsKLPhMTti3Ph+8QyFeml9kgzPdGXhJxIoqWXAq49Q2uPtUwCXQtjlbM3dSS/MvnaxOEDgMvFYq3iomeZ4mUC02G1vxrGazPlS0QP+M0AEzU6G9tRTp+W+l+ECfL9tsoiB/Hj7JDi6/v3PwBNarVGmUnbZMNPh5GkSP65uQkGqF5O0vEMjN/8uURuhhbSoiiLCPKqHieNINVajZrFoe0UHusDT2ezdYMrsPLanWc5QLFXrtCH86Bv0hMc5mTeMoFoLrb7z1XBiF6on7axzc1b2VRsZR+kuXs/KBp3pMNyStLTALt2Ut7WkBfaC1qI154qf3ticAt8vLQIDAQABo4IBoTCCAZ0wgekGA1UdEQSB4TCB3oITYWNjb3VudC5uZXRmbGl4LmNvbYINKi5uZXRmbGl4LmNvbYIKbmV0ZmxpeC5jYYILbmV0ZmxpeC5jb22CEnNpZ251cC5uZXRmbGl4LmNvbYIOd3d3Lm5ldGZsaXguY2GCEHd3dzEubmV0ZmxpeC5jb22CEHd3dzIubmV0ZmxpeC5jb22CEHd3dzMubmV0ZmxpeC5jb22CGWRldmVsb3Atc3RhZ2UubmV0ZmxpeC5jb22CGXJlbGVhc2Utc3RhZ2UubmV0ZmxpeC5jb22CD3d3dy5uZXRmbGl4LmNvbTALBgNVHQ8EBAMCBaAwHQYDVR0OBBYEFE1jo9YUxXUhqGTdaMDOaR/EQIo+MHUGA1UdIwRuMGyAFE1jo9YUxXUhqGTdaMDOaR/EQIo+oUmkRzBFMQswCQYDVQQGEwJBVTETMBEGA1UECBMKU29tZS1TdGF0ZTEhMB8GA1UEChMYSW50ZXJuZXQgV2lkZ2l0cyBQdHkgTHRkggkA58WIlkgVYtgwDAYDVR0TBAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAj4WWVIfGziML++kaqBh3ZxD+gYCShZjvzRrMudZs94okSzqE1B/mFUSvGbKKHwYDKqLvDPWHSE7wehnJLvGl7O+uMguMGH0Wv8PgiAYsBQSWba78hsEpJyJbezIv8TnA1hgZxBeUIrpI9PvhFB2yzPQz/HSGidMblWC79WPryIt+FX+gVf+jO0Q1tKbTjsM+xi8RjUJP3pRpsFwMElvOXmm44+0EL5uE30BeCX4Tjb1JJ0Rfs/wIp0SoIjqkUO+Fostb/EzlQ6gqrLF5ym7NqorlHnL0LzI9CrZCCMb1F+r1vTUf+98nlPOVTkCIQ/bZc4aKM3Dg31/FRGFSSf0EJQ==").map { it.toUByte() }, listOf(
            "account.netflix.com",
            "*.netflix.com",
            "netflix.ca",
            "netflix.com",
            "signup.netflix.com",
            "www.netflix.ca",
            "www1.netflix.com",
            "www2.netflix.com",
            "www3.netflix.com",
            "develop-stage.netflix.com",
            "release-stage.netflix.com",
            "www.netflix.com",
        ))
    }

    @kotlin.test.Test
    public fun noSubjectAltNames() {
        expectCertDnsNames(Base64.decode("MIIDGTCCAgGgAwIBAgIJAIgUVe0cNPwuMA0GCSqGSIb3DQEBCwUAMCMxCzAJBgNVBAYTAkZSMRQwEgYDVQQDDAtleGFtcGxlLmNvbTAeFw0xODA3MjYxMzU5MzRaFw0xOTA3MjYxMzU5MzRaMCMxCzAJBgNVBAYTAkZSMRQwEgYDVQQDDAtleGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALIY2ffgWb5q7zufjIfkieo4/UB1qSRrcc/Ub9KrOo4hqu4WC+PAzjoC5d4Jnsw6c9CCVzKac+sszteVsHutmDzNqvzxXuoxypssipM+Xlq3iTi22dWApJ/KpqhXp9YWddnigkChvFCOX/3KXkf20MXx+oYxhNR47LjOzT46pr6+JKBAfkBJNxDtg4Fis3B5UFIjnF+z/KnVjvWDcPNfpqHzIo1W8jiqGCvS3qyzupq7dLnN4uF/e0o/l7Ydsk9VCWNo5TINxxaXwHw1XXFsZ1ri+wCUthh9qxDdoSZlV7yLICbCAho3Ga1KFFOjs81vtGJOaxRDaVTLkccSWKeo9GsCAwEAAaNQME4wHQYDVR0OBBYEFIQJcuZpNeMG9DjkAovcOXZGW9rUMB8GA1UdIwQYMBaAFIQJcuZpNeMG9DjkAovcOXZGW9rUMAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBADfLaLTyvvDEN+Zf1AR/je7t+ZRKNBB3AkBKtVE+MaV5Zm6zcoBfFOegKGt3FTyDFxlWKtRnlOJWPBoHlU2EBm+bNk5C0dRrlOxQPLvvSlvumwtzYibcgXOf67SqDn5rm9oh90RxnOzzIKM4iVB7+GLPyKhcnZTzMKWEoSwI3qYZ1GFExxjxTrwvWAx5tkgZT2fPU5kbX9DTU4HORA6GzF0zf7Qx0PFyI1Xwo4Wvgm2owkGcjlji11Kwy8QIciT4BX4ApDOAAEtCIh9TntX9nmZmcJaxeJsTuddeo1HG4bH374DNlADmTFup+lHSWxdXoZ9Dyf7RZJVnACb/BX1lXZ8=").map { it.toUByte() }, listOf())
    }

    @kotlin.test.Test
    public fun listUriNames() {
        expectCertUriNames(Base64.decode("MIIDgTCCAmmgAwIBAgIUHhHHS0gRYL7sSdomNKacIW15KEYwDQYJKoZIhvcNAQELBQAwMTELMAkGA1UEBhMCVVMxEDAOBgNVBAoMB1Rlc3QgQ0ExEDAOBgNVBAMMB1Rlc3QgQ0EwHhcNMjAwMTAxMDAwMDAwWhcNMzAwMTAxMDAwMDAwWjAyMQswCQYDVQQGEwJVUzENMAsGA1UECgwEVGVzdDEUMBIGA1UEAwwLZXhhbXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCkcULtpC+8eBkr5UP8PJY/Yprx58F2LXFVs00VJaL1mGUiFuYULauMJu4ovUDUTHshJ7ZXtbkiKq4XHIwfsj6qFvy+AlJETTxMXKTTzPX1l1vdXl4Aet96QocyB+JrgySMe8jgPaPgOSe+IfVsbly9t383UJ9dVtWZZIhz5xETwzXPwtFKJlnF0vEq14BrAlLDCdMckvJlUD6vozB2xCWqH93PyAijJVZtdiiyIicMW9vNRbf8BVac3ejEcALB9RXG/aDyn7fCVvaeOtBhZxPxKIcIP5Kk8zs0Jq8yXSioCzCzKEKBmbVxytDz6NamLXESH8WN7YD/OCO3nCiZ6mqjAgMBAAGjgY8wgYwwZwYDVR0RBGAwXoILZXhhbXBsZS5jb22GE2h0dHBzOi8vZXhhbXBsZS5jb22GHGh0dHBzOi8vd3d3LmV4YW1wbGUuY29tL3BhdGiGHHNwaWZmZTovL2V4YW1wbGUub3JnL3NlcnZpY2UwDAYDVR0TAQH/BAIwADATBgNVHSUEDDAKBggrBgEFBQcDATANBgkqhkiG9w0BAQsFAAOCAQEAG8BFkaNtH0uQA3jblhusKhIufATb7fLeSfii5kMT/mPp6N0UWlwTvhijT67+umRXdNI/CNB4TPR4FUUoRDFKuGgfmsoswtWbs0e88ycp4kk80NUw08tkchDsSOiMLyarg+krVSD92t/K4606yV5veflDH5V6rofITHPfOmV84M3XLjC+dFGEmBbdjd6bVFVJDXYiEGXSLi7REtcBhGN3nnAiARpMEEYyvvr9pgr/dnJ8T6Csz3quotkiusR0+Xw34EJEc02CMoXxqL3MWAu4+3oZbA15edDD/GCVtqPW7c9/ZBE7almhbveN5G7fyGt75uTznl8QUJg+qXpWoDt9IQ==").map { it.toUByte() }, listOf("https://example.com", "https://www.example.com/path", "spiffe://example.org/service"))
    }

    @kotlin.test.Test
    public fun noUriNames() {
        expectCertUriNames(Base64.decode("MIIDGTCCAgGgAwIBAgIJAIgUVe0cNPwuMA0GCSqGSIb3DQEBCwUAMCMxCzAJBgNVBAYTAkZSMRQwEgYDVQQDDAtleGFtcGxlLmNvbTAeFw0xODA3MjYxMzU5MzRaFw0xOTA3MjYxMzU5MzRaMCMxCzAJBgNVBAYTAkZSMRQwEgYDVQQDDAtleGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALIY2ffgWb5q7zufjIfkieo4/UB1qSRrcc/Ub9KrOo4hqu4WC+PAzjoC5d4Jnsw6c9CCVzKac+sszteVsHutmDzNqvzxXuoxypssipM+Xlq3iTi22dWApJ/KpqhXp9YWddnigkChvFCOX/3KXkf20MXx+oYxhNR47LjOzT46pr6+JKBAfkBJNxDtg4Fis3B5UFIjnF+z/KnVjvWDcPNfpqHzIo1W8jiqGCvS3qyzupq7dLnN4uF/e0o/l7Ydsk9VCWNo5TINxxaXwHw1XXFsZ1ri+wCUthh9qxDdoSZlV7yLICbCAho3Ga1KFFOjs81vtGJOaxRDaVTLkccSWKeo9GsCAwEAAaNQME4wHQYDVR0OBBYEFIQJcuZpNeMG9DjkAovcOXZGW9rUMB8GA1UdIwQYMBaAFIQJcuZpNeMG9DjkAovcOXZGW9rUMAwGA1UdEwQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBADfLaLTyvvDEN+Zf1AR/je7t+ZRKNBB3AkBKtVE+MaV5Zm6zcoBfFOegKGt3FTyDFxlWKtRnlOJWPBoHlU2EBm+bNk5C0dRrlOxQPLvvSlvumwtzYibcgXOf67SqDn5rm9oh90RxnOzzIKM4iVB7+GLPyKhcnZTzMKWEoSwI3qYZ1GFExxjxTrwvWAx5tkgZT2fPU5kbX9DTU4HORA6GzF0zf7Qx0PFyI1Xwo4Wvgm2owkGcjlji11Kwy8QIciT4BX4ApDOAAEtCIh9TntX9nmZmcJaxeJsTuddeo1HG4bH374DNlADmTFup+lHSWxdXoZ9Dyf7RZJVnACb/BX1lXZ8=").map { it.toUByte() }, listOf())
    }

    @kotlin.test.Test
    public fun mixedSanTypes() {
        // The uriSanEe.der certificate has both DNS and URI SANs
        val der = CertificateDer.from(Base64.decode("MIIDgTCCAmmgAwIBAgIUHhHHS0gRYL7sSdomNKacIW15KEYwDQYJKoZIhvcNAQELBQAwMTELMAkGA1UEBhMCVVMxEDAOBgNVBAoMB1Rlc3QgQ0ExEDAOBgNVBAMMB1Rlc3QgQ0EwHhcNMjAwMTAxMDAwMDAwWhcNMzAwMTAxMDAwMDAwWjAyMQswCQYDVQQGEwJVUzENMAsGA1UECgwEVGVzdDEUMBIGA1UEAwwLZXhhbXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCkcULtpC+8eBkr5UP8PJY/Yprx58F2LXFVs00VJaL1mGUiFuYULauMJu4ovUDUTHshJ7ZXtbkiKq4XHIwfsj6qFvy+AlJETTxMXKTTzPX1l1vdXl4Aet96QocyB+JrgySMe8jgPaPgOSe+IfVsbly9t383UJ9dVtWZZIhz5xETwzXPwtFKJlnF0vEq14BrAlLDCdMckvJlUD6vozB2xCWqH93PyAijJVZtdiiyIicMW9vNRbf8BVac3ejEcALB9RXG/aDyn7fCVvaeOtBhZxPxKIcIP5Kk8zs0Jq8yXSioCzCzKEKBmbVxytDz6NamLXESH8WN7YD/OCO3nCiZ6mqjAgMBAAGjgY8wgYwwZwYDVR0RBGAwXoILZXhhbXBsZS5jb22GE2h0dHBzOi8vZXhhbXBsZS5jb22GHGh0dHBzOi8vd3d3LmV4YW1wbGUuY29tL3BhdGiGHHNwaWZmZTovL2V4YW1wbGUub3JnL3NlcnZpY2UwDAYDVR0TAQH/BAIwADATBgNVHSUEDDAKBggrBgEFBQcDATANBgkqhkiG9w0BAQsFAAOCAQEAG8BFkaNtH0uQA3jblhusKhIufATb7fLeSfii5kMT/mPp6N0UWlwTvhijT67+umRXdNI/CNB4TPR4FUUoRDFKuGgfmsoswtWbs0e88ycp4kk80NUw08tkchDsSOiMLyarg+krVSD92t/K4606yV5veflDH5V6rofITHPfOmV84M3XLjC+dFGEmBbdjd6bVFVJDXYiEGXSLi7REtcBhGN3nnAiARpMEEYyvvr9pgr/dnJ8T6Csz3quotkiusR0+Xw34EJEc02CMoXxqL3MWAu4+3oZbA15edDD/GCVtqPW7c9/ZBE7almhbveN5G7fyGt75uTznl8QUJg+qXpWoDt9IQ==").map { it.toUByte() })
        val cert = EndEntityCert.tryFrom(der).expect("should parse end entity certificate correctly")
        // Verify it has the DNS name
        check(cert.validDnsNames().eq(listOf("example.com")))
        // Verify it has the URI names
        check(cert.validUriNames().eq(listOf("https://example.com", "https://www.example.com/path", "spiffe://example.org/service")))
    }

    @kotlin.test.Test
    public fun withScts() {
        val ee: List<UByte> = Base64.decode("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").map { it.toUByte() }
        val ee1 = CertificateDer.from(ee)
        val cert = EndEntityCert.tryFrom(ee1).unwrap()
        val expectScts = Vec.from(listOf(LogIdAndTimestamp(logId = listOf(41, 121, 190, 240, 158, 57, 57, 33, 240, 86, 115, 159, 99, 165, 119, 229, 190, 87, 125, 156, 96, 10, 248, 249, 77, 93, 38, 92, 37, 93, 199, 132), timestampMs = 1635197764079), LogIdAndTimestamp(logId = listOf(81, 163, 176, 245, 253, 1, 121, 156, 86, 109, 184, 55, 120, 143, 12, 164, 122, 204, 27, 39, 203, 247, 158, 136, 66, 154, 13, 254, 212, 139, 5, 229), timestampMs = 1635197764090), LogIdAndTimestamp(logId = listOf(65, 200, 202, 177, 223, 34, 70, 74, 16, 198, 161, 58, 9, 66, 135, 94, 78, 49, 139, 27, 3, 235, 235, 75, 199, 104, 240, 144, 98, 150, 6, 246), timestampMs = 1635197764024)), NativeHandleTypeLayout<LogIdAndTimestamp>())
        check((Result.Ok(expectScts)).rustEquals(run<Result<Vec<LogIdAndTimestamp, Global>, io.github.kotlinmania.rustlswebpki.sct.Error>> { val collectAcc = Vec.new<LogIdAndTimestamp>(NativeHandleTypeLayout<LogIdAndTimestamp>()); for (collectItem in cert.sctLogTimestamps().unwrap()) { when (collectItem) { is Result.Ok<*, *> -> collectAcc.push(collectItem.okValue()); is Result.Err<*, *> -> return@run Result.Err<Vec<LogIdAndTimestamp, Global>, io.github.kotlinmania.rustlswebpki.sct.Error>(collectItem.errValue()) } }; Result.Ok<Vec<LogIdAndTimestamp, Global>, io.github.kotlinmania.rustlswebpki.sct.Error>(collectAcc) }))
    }

    @kotlin.test.Test
    public fun noScts() {
        val der = CertificateDer.from(Base64.decode("MIIDgTCCAmmgAwIBAgIUHhHHS0gRYL7sSdomNKacIW15KEYwDQYJKoZIhvcNAQELBQAwMTELMAkGA1UEBhMCVVMxEDAOBgNVBAoMB1Rlc3QgQ0ExEDAOBgNVBAMMB1Rlc3QgQ0EwHhcNMjAwMTAxMDAwMDAwWhcNMzAwMTAxMDAwMDAwWjAyMQswCQYDVQQGEwJVUzENMAsGA1UECgwEVGVzdDEUMBIGA1UEAwwLZXhhbXBsZS5jb20wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCkcULtpC+8eBkr5UP8PJY/Yprx58F2LXFVs00VJaL1mGUiFuYULauMJu4ovUDUTHshJ7ZXtbkiKq4XHIwfsj6qFvy+AlJETTxMXKTTzPX1l1vdXl4Aet96QocyB+JrgySMe8jgPaPgOSe+IfVsbly9t383UJ9dVtWZZIhz5xETwzXPwtFKJlnF0vEq14BrAlLDCdMckvJlUD6vozB2xCWqH93PyAijJVZtdiiyIicMW9vNRbf8BVac3ejEcALB9RXG/aDyn7fCVvaeOtBhZxPxKIcIP5Kk8zs0Jq8yXSioCzCzKEKBmbVxytDz6NamLXESH8WN7YD/OCO3nCiZ6mqjAgMBAAGjgY8wgYwwZwYDVR0RBGAwXoILZXhhbXBsZS5jb22GE2h0dHBzOi8vZXhhbXBsZS5jb22GHGh0dHBzOi8vd3d3LmV4YW1wbGUuY29tL3BhdGiGHHNwaWZmZTovL2V4YW1wbGUub3JnL3NlcnZpY2UwDAYDVR0TAQH/BAIwADATBgNVHSUEDDAKBggrBgEFBQcDATANBgkqhkiG9w0BAQsFAAOCAQEAG8BFkaNtH0uQA3jblhusKhIufATb7fLeSfii5kMT/mPp6N0UWlwTvhijT67+umRXdNI/CNB4TPR4FUUoRDFKuGgfmsoswtWbs0e88ycp4kk80NUw08tkchDsSOiMLyarg+krVSD92t/K4606yV5veflDH5V6rofITHPfOmV84M3XLjC+dFGEmBbdjd6bVFVJDXYiEGXSLi7REtcBhGN3nnAiARpMEEYyvvr9pgr/dnJ8T6Csz3quotkiusR0+Xw34EJEc02CMoXxqL3MWAu4+3oZbA15edDD/GCVtqPW7c9/ZBE7almhbveN5G7fyGt75uTznl8QUJg+qXpWoDt9IQ==").map { it.toUByte() })
        val cert = EndEntityCert.tryFrom(der).unwrap()
        check((Result.Ok(Vec.new())).rustEquals(run<Result<Vec<LogIdAndTimestamp, Global>, io.github.kotlinmania.rustlswebpki.sct.Error>> { val collectAcc = Vec.new<LogIdAndTimestamp>(NativeHandleTypeLayout<LogIdAndTimestamp>()); for (collectItem in cert.sctLogTimestamps().unwrap()) { when (collectItem) { is Result.Ok<*, *> -> collectAcc.push(collectItem.okValue()); is Result.Err<*, *> -> return@run Result.Err<Vec<LogIdAndTimestamp, Global>, io.github.kotlinmania.rustlswebpki.sct.Error>(collectItem.errValue()) } }; Result.Ok<Vec<LogIdAndTimestamp, Global>, io.github.kotlinmania.rustlswebpki.sct.Error>(collectAcc) }))
    }
}
