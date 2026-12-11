// port-lint: tests tests/cert_v1_unsupported.rs
package io.github.kotlinmania.rustlswebpki.tests.certv1unsupported

import io.github.kotlinmania.rcgen.keypair.err
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlswebpki.endentity.EndEntityCert
import io.github.kotlinmania.rustlswebpki.error.Error
import kotlin.io.encoding.Base64

public class CertV1UnsupportedTests {
    @kotlin.test.Test
    public fun testCertV1Unsupported() {
        // Check with `openssl x509 - text - noout - in certV1.der - inform DER`
        // to verify this is a correct version 1 certificate.
        val ca = CertificateDer.from(Base64.decode("MIIDJTCCAg0CCQDW66qdMCr4CTANBgkqhkiG9w0BAQUFADBSMQswCQYDVQQGEwJVUzEPMA0GA1UECAwGRGVuaWFsMRQwEgYDVQQHDAtTcHJpbnRmaWVsZDEMMAoGA1UECgwDRGlzMQ4wDAYDVQQDDAVteS5jYTAeFw0yMTAyMTYwMzM4NDlaFw0yMTAyMTcwMzM4NDlaMFcxCzAJBgNVBAYTAlVTMQ0wCwYDVQQIDARVdGFoMQ4wDAYDVQQHDAVQcm92bzEVMBMGA1UECgwMQUNNRSBTZXJ2aWNlMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC/XFnzWmZJzgDaRUZPg/bibldvkMQQpR1nFNL+dx1xCK4SH6nG2AL0qPrTguEHaDjKmqOryFErhC5QGdp+MW5us/Ds004/o90uCM1XKi/acMzon9psRhdiS5n6LMiojnYtbDR5pfs6yPFJfeqHZVytXehh8ftnNr9z2VR5grnqCAj6p7l4HcIOPoQIiqMqtsWprc7i6wvwZeRpx6hwH7LcrrQwO27WCcq9AKLjZjkQWBYcGKMvDUgWwu7Z5nU4MCzIwIYmw8dDaqAIViWPxxTJNIRJSkc6uHo1wy5Ud2syow04r/DwphBjztFu8C1Ic7SOX45kng1aMClNnih4tybbAgMBAAEwDQYJKoZIhvcNAQEFBQADggEBAEDsSBEINTm81Qnp2lFaSvavdGX+DnwQoJlgZBwJLqdkIZway8emflkjAA2qBjOujVx8+5lsbQEjoV6YBvnU4zu47Gp/rznvoaeWjF/s3fh3ByWm93Fb0f2DdchQboBIGpc4U2cSzCoaOUcvA0HVJzpcUGThfxV1R7NYx8AuNksSX8b5770F8pfxR2eNDdHzj1YFYCa8OlThVcgFXr2cUWNUnvfqCwWKjgUI+8M01H8yLJdOLfWUO7h9fzNm9PtacBpppADKRHJz02vFybcrmuVmv8Pg9fVeaywpXbACAfPX4HpZ+2GlE9qphFwj1mdZbY2ALTV+f1OPWwtosSuzLLs=").map { it.toUByte() })
        check((Error.UnsupportedCertVersion).rustEquals(EndEntityCert.tryFrom(ca).err()))
    }
}
