// port-lint: tests tests/cert_without_extensions.rs
package io.github.kotlinmania.rustlswebpki.tests.certwithoutextensions

import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlswebpki.endentity.EndEntityCert
import kotlin.io.encoding.Base64

public class CertWithoutExtensionsTests {
    @kotlin.test.Test
    public fun certWithoutExtensionsTest() {
        // Check the certificate is valid with
        // `openssl x509 - in certWithoutExtensions.der - inform DER - text - noout`
        val ca = CertificateDer.from(Base64.decode("MIIDKjCCAhKgAwIBAgIJANbrqp0wKvglMA0GCSqGSIb3DQEBBQUAMFIxCzAJBgNVBAYTAlVTMQ8wDQYDVQQIDAZEZW5pYWwxFDASBgNVBAcMC1NwcmludGZpZWxkMQwwCgYDVQQKDANEaXMxDjAMBgNVBAMMBW15LmNhMB4XDTIxMDIxNjA2MTY1MloXDTIxMDIxNzA2MTY1MlowVzELMAkGA1UEBhMCVVMxDTALBgNVBAgMBFV0YWgxDjAMBgNVBAcMBVByb3ZvMRUwEwYDVQQKDAxBQ01FIFNlcnZpY2UxEjAQBgNVBAMMCWxvY2FsaG9zdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKx/WAOyeicbn+PU5lg8Y9BCLsAt5WuQB8oL8pfrrvE6zHiDostjKIJl7ZIiWhDdCDswze0WIS9hhO49Gt/upnqjBmDMxLbbwbPfJPIp9DE557a7/4Gp4WsCFtg7UADX7BVbcHQvyO9i/RKCCCIGEWPzeTvKw4SEXldizt2771J6O+8rmoXC00aYVcXcBqztIgz9diqaMleZl59dIdYT+9utfL4LbQ6NKRfwMyaWkawgjm6PmGmbrdp+UyhbatWrKjpQduLYtb4z1E+SrAW35VbOz+R0T28XlpP6udHE6GwrcfJjbsk9T+pdn7UL09PiJF7TGFj6O13tiC/If7Oq5vcCAwEAATANBgkqhkiG9w0BAQUFAAOCAQEAsRwPbvjWlFtAEcmPnNRzzogCCAQvig3nMdCsuNU8jtNfY4Oyr9EbTuTrw/BR7M2HqE1QlxfD9td60ZqOFKHNgEr/cRvplfrJZFOGpVMQQzPuBD6yf7MChL9jfdQAaho9ecj4AAm0vPeVkMmXIi899sPQJYJ5Gew85j+7IQuqV6L2eauEDsNp62hYkI9QgnHOSWeiaXwNGP1TJt4daznHuYbiOOQHGmmAFDAoVRvUne0o8eZhcj6JTxx8cykeQZ3MVG3+/InGJ8zwkpevenSgmdokY2R2xazsItW4i8+vPFeYBM6MiSFjK64kS/YQywDBUIOBCfnPZPlTUR0Jf+drdA==").map { it.toUByte() })
        check(EndEntityCert.tryFrom(ca).isOk())
    }

    @kotlin.test.Test
    public fun certWithEmptyExtensionsTest() {
        // Check the certificate is valid with
        // `openssl x509 - in certWithEmptyExtensions.der - inform DER - text - noout`
        val ca = CertificateDer.from(Base64.decode("MIICVjCCAT6gAwIBAgIBQjANBgkqhkiG9w0BAQsFADAsMQswCQYDVQQGEwJVUzEMMAoGA1UECgwDT3JnMQ8wDQYDVQQDDAZyb290Q0EwHhcNMjUwMzI2MjIxODI1WhcNMjYwMzI2MjIxODI1WjAxMQswCQYDVQQGEwJVUzEMMAoGA1UECgwDT3JnMRQwEgYDVQQDDAtleGFtcGxlLmNvbTCBnzANBgkqhkiG9w0BAQEFAAOBjQAwgYkCgYEAsHpYGlfbynn6DNH+k4JIBP1B/ZZmwP63K2R2zplArmWo/aEmYJ27VPsU65VGkWARWSiUn6Ja22sP0I5Y3Q0ueFe0UMTTk+pk4uu6Hakfp+Pf23WgIdGUPFb3upW1S7sGa1BUC3/Ud+4TAR8F98Ro8/yWZxqJU3JehHGNs4C1dCsCAwEAAaMCMAAwDQYJKoZIhvcNAQELBQADggEBAF2fRBByoDts9hE1hGcVN5x0BTu5aQDhxFC3wy6gm31PBOLQYI9zfOzaOMoh9bf2aCOGRIBBXQEhAwbEFDbuO6PiN0WPrgTo4nB3aBh6VVFEuHtYJhmYA1YDs5ELG20fHRxIpKkBtd6uUPHBjFuWBI7uZkoiCyT4EQYqQcJPk6QYcPpu2hq1tBbhJV/BDapKAWt3TB088h60S72MmJCErsjkOVl6XLzl08gJBWtntyXvsS1B0K1X1mH3u0UxALL484R9wUZ6Ja6U+WDxbkczps6UctOKbIzJHaC8ElPZfdmRtftL2ArncHgliXZb6lQCN5EmD9hohd+b/iSP2TXIj/U=").map { it.toUByte() })
        check(EndEntityCert.tryFrom(ca).isOk())
    }
}
