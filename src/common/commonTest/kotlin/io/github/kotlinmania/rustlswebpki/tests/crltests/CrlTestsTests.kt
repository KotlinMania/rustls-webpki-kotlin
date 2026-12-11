// port-lint: tests tests/crl_tests.rs
package io.github.kotlinmania.rustlswebpki.tests.crltests

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlswebpki.crl.types.BorrowedCertRevocationList
import io.github.kotlinmania.rustlswebpki.crl.types.CertRevocationList
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import kotlin.io.encoding.Base64

public val REVOKED_SERIAL: List<UByte> = listOf(0x03u.toUByte(), 0xAEu.toUByte(), 0x51u.toUByte(), 0xDBu.toUByte(), 0x51u.toUByte(), 0x15u.toUByte(), 0x5Au.toUByte(), 0x3Cu.toUByte())

public val REVOKED_SERIAL_NEGATIVE: List<UByte> = listOf(0xfdu.toUByte(), 0x78u.toUByte(), 0xa8u.toUByte(), 0x4eu.toUByte())

// because cert.Cert.serial is the raw DER integer encoding, this includes a leading
// zero if one is required to make the twos complement representation positive.  in this case
// one is required.
public val REVOKED_SERIAL_WITH_TOP_BIT_SET: List<UByte> = listOf(0x00u.toUByte(), 0x80u.toUByte(), 0xfeu.toUByte(), 0xedu.toUByte(), 0xf0u.toUByte(), 0x0du.toUByte())

public class CrlTestsTests {
    @kotlin.test.Test
    public fun parseValidCrl() {
        // We should be able to parse a valid CRL without error, and find the revoked serial.
        val crl = Base64.decode("MIIBmDCCAR8CAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val borrowedCrl = BorrowedCertRevocationList.fromDer(crl).expect("failed to parse valid crl")
        run {
            val crl1: CertRevocationList = CertRevocationList.from(borrowedCrl.toOwned().unwrap())
            check(crl1.findSerial(REVOKED_SERIAL).unwrap() != null)
        }
        val crl2: CertRevocationList = borrowedCrl.into()
        check(crl2.findSerial(REVOKED_SERIAL).unwrap() != null)
    }

    @kotlin.test.Test
    public fun parseEmptyCrl() {
        // We should be able to parse an empty CRL without error, and find no revoked certs.
        val crl = Base64.decode("MIGmME8CAQEwCgYIKoZIzj0EAwIwABcNMjMwNDEyMTgwODE1WhcNMjMwNDEzMTgwODE1WqAeMBwwDgYDVR0jBAcwBYADwP/uMAoGA1UdFAQDAgEKMAoGCCqGSM49BAMCA0cAMEQCIFzKsXDnFWdlM57imb+AiKZo78UiOF6tsvaqDjHzv3YoAiAUleAKz1ekBn+s4DLPFtZ4WN4+INI5cNDOgFLjDyrjgg==").map { it.toUByte() }
        val borrowedCrl = BorrowedCertRevocationList.fromDer(crl).expect("failed to parse empty crl")
        run {
            // We should also be able to create an owned empty CRL without error.
            val res = borrowedCrl.toOwned()
            check(res.isOk())
        }
        check(borrowedCrl.intoIter().next() == null)
    }

    @kotlin.test.Test
    public fun parseMismatchedSigalgCrl() {
        // Parsing a CRL with a mismatched outer/inner signature algorithm should fail.
        val crl = Base64.decode("MIIBmDCCAR8CAQEwCgYIKoZIzj0EA2MwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val res = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            res is Result.Err && res.errValue() == Error.SignatureAlgorithmMismatch -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun parseBadThisUpdateCrl() {
        // Parsing a CRL with an invalid this update time should error.
        val crl = Base64.decode("MIGaMEICAQEwCgYIKoZIzj0EAwIwABgPMDAwMTAxMDEwMDAwMDBaoB4wHDAOBgNVHSMEBzAFgAPA/+4wCgYDVR0UBAMCAQowCgYIKoZIzj0EAwIDSAAwRQIhAP/ZnSi0XbKJOpVuiTVjTen3Kj0dyYjqA4ACi/fLC7R9AiBCd/mz3GGsnr47EV4U8hrQp57j4vdkcA4I10+zlGcEAQ==").map { it.toUByte() }
        val res = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            res is Result.Err && res.errValue() == Error.BadDerTime -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun parseMissingNextUpdateCrl() {
        // Parsing a CRL with a missing next update time should error.
        val crl = Base64.decode("MIIBiTCCARACAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1owKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val res = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            res is Result.Err && res.errValue() is Error.TrailingData && (res.errValue() as Error.TrailingData).value == DerTypeId.Time -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun parseWrongVersionCrl() {
        // Parsing a CRL with an unsupported version should error.
        val crl = Base64.decode("MIIBmDCCAR8CAQAwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val res = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            res is Result.Err && res.errValue() == Error.UnsupportedCrlVersion -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun parseMissingExtsCrl() {
        // Parsing a CRL with no list extensions should error.
        val crl = Base64.decode("MIIBGzCBowIBATAKBggqhkjOPQQDAzBJMQswCQYDVQQGEwJYWDEVMBMGA1UEChMMQm91bGRlciBUZXN0MSMwIQYDVQQDExooVEVTVCkgRWxlZ2FudCBFbGVwaGFudCBFMRcNMjIxMDEwMjAxMjA3WhcNMjIxMDE5MjAxMjA2WjApMCcCCAOuUdtRFVo8Fw0yMjEwMTAxOTEyMDdaMAwwCgYDVR0VBAMKAQEwCgYIKoZIzj0EAwMDZwAwZAIwLw5CFJ02GryeofOtOjA8hYdrsP3BfjlZzOLBPJ1HRstF2INIRn20eDGPpEcUUGsiAjBXkD6XKSK9M4F6T+pVF1NK3C0r2rbmnkEla9uJxo2ez8tL3PeMNJ+4nWfMI3ufvzM=").map { it.toUByte() }
        val res = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            res is Result.Err && res.errValue() == Error.MalformedExtensions -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun parseDeltaCrl() {
        // Parsing a CRL with an extension indicating its a delta CRL should error.
        val crl = Base64.decode("MIIBrTCCATQCAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoIGOMIGLMB8GA1UdIwQYMBaAFAHau3rLJSCOXnnW+ZZCLwJBKQe+MBEGA1UdFAQKAggXHM495IK6YTARBgNVHRsECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val res = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            res is Result.Err && res.errValue() == Error.UnsupportedDeltaCrl -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun parseUnknownCritExtCrl() {
        // Parsing a CRL with an unknown critical list extension should error.
        val crl = Base64.decode("MIIBqzCCATICAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoIGMMIGJMB8GA1UdIwQYMBaAFAHau3rLJSCOXnnW+ZZCLwJBKQe+MBEGA1UdFAQKAggXHM495IK6YTAPBgNVHUUBAf8EBQIDwP/uMEIGA1UdHAEB/wQ4MDagMaAvhi1odHRwOi8vYy5ib3VsZGVyLnRlc3QvNjYyODM3NTY5MTM1ODgyODgvMC5jcmyBAf8wCgYIKoZIzj0EAwMDZwAwZAIwLw5CFJ02GryeofOtOjA8hYdrsP3BfjlZzOLBPJ1HRstF2INIRn20eDGPpEcUUGsiAjBXkD6XKSK9M4F6T+pVF1NK3C0r2rbmnkEla9uJxo2ez8tL3PeMNJ+4nWfMI3ufvzM=").map { it.toUByte() }
        val res = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            res is Result.Err && res.errValue() == Error.UnsupportedCriticalExtension -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun parseNegativeCrlNumberCrl() {
        // Parsing a CRL with a negative CRL number should error.
        val crl = Base64.decode("MIGpMFICAQEwCgYIKoZIzj0EAwIwABcNMjMwNDEyMTgwODE1WhcNMjMwNDEzMTgwODE1WqAhMB8wDgYDVR0jBAcwBYADwP/uMA0GA1UdFAQGAgT9eKhOMAoGCCqGSM49BAMCA0cAMEQCIFA8lVWmhHV69/gJhfhI8OY2kmfCUX9JSpZKyl32D/kOAiAQM5t9b84nXPXnHDswhgBjTtyWMcP3W28ukSAIWn9RdQ==").map { it.toUByte() }
        val res = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            res is Result.Err && res.errValue() == Error.InvalidCrlNumber -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun parseTooLongCrlNumberCrl() {
        // Parsing a CRL with a CRL number > 20 octets should error.
        val crl = Base64.decode("MIIBrzCCATYCAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoIGQMIGNMB8GA1UdIwQYMBaAFAHau3rLJSCOXnnW+ZZCLwJBKQe+MCYGA1UdFAQfAh0gICAgICAgICAgICAgICAgICAgICAgICAgICAgIDBCBgNVHRwBAf8EODA2oDGgL4YtaHR0cDovL2MuYm91bGRlci50ZXN0LzY2MjgzNzU2OTEzNTg4Mjg4LzAuY3JsgQH/MAoGCCqGSM49BAMDA2cAMGQCMC8OQhSdNhq8nqHzrTowPIWHa7D9wX45WcziwTydR0bLRdiDSEZ9tHgxj6RHFFBrIgIwV5A+lykivTOBek/qVRdTStwtK9q25p5BJWvbicaNns/LS9z3jDSfuJ1nzCN7n78z").map { it.toUByte() }
        val res = BorrowedCertRevocationList.fromDer(crl)
        check(when {
            res is Result.Err && res.errValue() == Error.InvalidCrlNumber -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun parseEntryNegativeSerialCrl() {
        val crl = Base64.decode("MIIBlDCCARsCAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowJTAjAgT9eKhOFw0yMjEwMTAxOTEyMDdaMAwwCgYDVR0VBAMKAQGgejB4MB8GA1UdIwQYMBaAFAHau3rLJSCOXnnW+ZZCLwJBKQe+MBEGA1UdFAQKAggXHM495IK6YTBCBgNVHRwBAf8EODA2oDGgL4YtaHR0cDovL2MuYm91bGRlci50ZXN0LzY2MjgzNzU2OTEzNTg4Mjg4LzAuY3JsgQH/MAoGCCqGSM49BAMDA2cAMGQCMC8OQhSdNhq8nqHzrTowPIWHa7D9wX45WcziwTydR0bLRdiDSEZ9tHgxj6RHFFBrIgIwV5A+lykivTOBek/qVRdTStwtK9q25p5BJWvbicaNns/LS9z3jDSfuJ1nzCN7n78z").map { it.toUByte() }
        val borrowedCrl = BorrowedCertRevocationList.fromDer(crl).unwrap()
        run {
            val crl1: CertRevocationList = CertRevocationList.from(borrowedCrl.toOwned().unwrap())
            check(crl1.findSerial(REVOKED_SERIAL).expect("looking for REVOKED_SERIAL failed") == null)
            check(crl1.findSerial(REVOKED_SERIAL_NEGATIVE).expect("looking for REVOKED_SERIAL_NEGATIVE failed") != null)
        }
        val crl2: CertRevocationList = borrowedCrl.into()
        check(crl2.findSerial(REVOKED_SERIAL).expect("looking for REVOKED_SERIAL failed") == null)
        check(crl2.findSerial(REVOKED_SERIAL_NEGATIVE).expect("looking for REVOKED_SERIAL_NEGATIVE failed") != null)
    }

    @kotlin.test.Test
    public fun parseEntryTopbitSerialCrl() {
        val crl = Base64.decode("MIIBljCCAR0CAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowJzAlAgYAgP7t8A0XDTIyMTAxMDE5MTIwN1owDDAKBgNVHRUEAwoBAaB6MHgwHwYDVR0jBBgwFoAUAdq7esslII5eedb5lkIvAkEpB74wEQYDVR0UBAoCCBcczj3kgrphMEIGA1UdHAEB/wQ4MDagMaAvhi1odHRwOi8vYy5ib3VsZGVyLnRlc3QvNjYyODM3NTY5MTM1ODgyODgvMC5jcmyBAf8wCgYIKoZIzj0EAwMDZwAwZAIwLw5CFJ02GryeofOtOjA8hYdrsP3BfjlZzOLBPJ1HRstF2INIRn20eDGPpEcUUGsiAjBXkD6XKSK9M4F6T+pVF1NK3C0r2rbmnkEla9uJxo2ez8tL3PeMNJ+4nWfMI3ufvzM=").map { it.toUByte() }
        val borrowedCrl = BorrowedCertRevocationList.fromDer(crl).unwrap()
        run {
            val crl1: CertRevocationList = CertRevocationList.from(borrowedCrl.toOwned().unwrap())
            check(crl1.findSerial(REVOKED_SERIAL_WITH_TOP_BIT_SET).expect("failed to look for REVOKED_SERIAL_WITH_TOP_BIT_SET") != null)
        }
        val crl2: CertRevocationList = borrowedCrl.into()
        check(crl2.findSerial(REVOKED_SERIAL_WITH_TOP_BIT_SET).expect("failed to look for REVOKED_SERIAL_WITH_TOP_BIT_SET") != null)
    }

    @kotlin.test.Test
    public fun parseEntryWithoutExtsCrl() {
        // Parsing a CRL that includes a revoked entry that has no extensions shouldn't error, and we
        // should find the expected revoked certificate.
        val crl = Base64.decode("MIIBijCCARECAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowGzAZAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WqB6MHgwHwYDVR0jBBgwFoAUAdq7esslII5eedb5lkIvAkEpB74wEQYDVR0UBAoCCBcczj3kgrphMEIGA1UdHAEB/wQ4MDagMaAvhi1odHRwOi8vYy5ib3VsZGVyLnRlc3QvNjYyODM3NTY5MTM1ODgyODgvMC5jcmyBAf8wCgYIKoZIzj0EAwMDZwAwZAIwLw5CFJ02GryeofOtOjA8hYdrsP3BfjlZzOLBPJ1HRstF2INIRn20eDGPpEcUUGsiAjBXkD6XKSK9M4F6T+pVF1NK3C0r2rbmnkEla9uJxo2ez8tL3PeMNJ+4nWfMI3ufvzM=").map { it.toUByte() }
        val borrowedCrl = BorrowedCertRevocationList.fromDer(crl).expect("unexpected error parsing crl")
        run {
            val crl1: CertRevocationList = CertRevocationList.from(borrowedCrl.toOwned().unwrap())
            check(crl1.findSerial(REVOKED_SERIAL).unwrap() != null)
        }
        val crl2: CertRevocationList = borrowedCrl.into()
        check(crl2.findSerial(REVOKED_SERIAL).unwrap() != null)
    }

    @kotlin.test.Test
    public fun parseEntryWithEmptyExtsSeq() {
        // Parsing a CRL that has a revoked cert entry with an empty extensions sequence shouldn't error.
        val crl = Base64.decode("MIICKzCCARMCAQEwDQYJKoZIhvcNAQELBQAwdTELMAkGA1UEBhMCREUxJTAjBgNVBAoTHFQtU3lzdGVtcyBJbnRlcm5hdGlvbmFsIEdtYkgxHzAdBgNVBAsTFlQtU3lzdGVtcyBUcnVzdCBDZW50ZXIxHjAcBgNVBAMTFVRlbGVTZWMgQnVzaW5lc3MgQ0EgMRcNMjMwNDE2MTAzOTM3WhcNMjMwNDI0MTAzOTM2WjAeMBwCCQCDYfM1KcIcjBcNMTkxMjA5MTEwNTA0WjAAoEowSDAYBgNVHTwEERgPMjAyMjA0MTYwMDAwMDBaMB8GA1UdIwQYMBaAFIaIkx+L61WWZdVHAb03jHzNqMejMAsGA1UdFAQEAgIXcjANBgkqhkiG9w0BAQsFAAOCAQEAOpMr/XVsKPUr8n7covPiV01pc7ubUNOZdDQtpEL5N2jDT09y2tQiG0kB5PXQCBT9ef487H/fhMKAfl+UU1DRndAFzLjz5q8FjgHxY7kVlO/7hwMo1ZCVEYT0OXdQcSW1+i/c82VeuyXUXEwilXZmvHowxmfEjQoQkh6GWD2w/fmDhebuzLKQ5sK9SL5OKCj7oHndOdOBldnboIM9w7hQfjpnZ4O4cGg6pSiIyV2trCL07Gq4v+9P+oRAq28ysEwAZbQpQTeli65NzsM2sJlZX05yoL3QijrnH/CUHt1Eu6ygXZcDFtIjM4WmVpdzE1DyPVLobmg6E2GBm4js2N4Ijg==").map { it.toUByte() }
        val res = BorrowedCertRevocationList.fromDer(crl)
        check(res.isOk())
        run {
            val res1 = res.unwrap().toOwned()
            check(res1.isOk())
        }
    }

    @kotlin.test.Test
    public fun parseEntryUnknownCritExtCrl() {
        // Parsing a CRL that includes a revoked entry that has an unknown critical extension shouldn't
        // error up-front because the problem is with a revoked cert entry.
        val crl = Base64.decode("MIIBpzCCAS4CAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowODA2AggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAbMAoGA1UdFQQDCgEBMA0GA1UdYwEB/wQDCgEBoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val borrowedCrl = BorrowedCertRevocationList.fromDer(crl).unwrap()
        run {
            // Parsing the CRL as an owned CRL should error since it will process the revoked certs.
            val res = borrowedCrl.toOwned()
            check(when {
                res is Result.Err && res.errValue() == Error.UnsupportedCriticalExtension -> true
                else -> false
            })
        }
        // but should error when we try to find a revoked serial due to the entry with the unsupported
        // critical ext.
        val crl1: CertRevocationList = borrowedCrl.into()
        val res1 = crl1.findSerial(REVOKED_SERIAL)
        check(when {
            res1 is Result.Err && res1.errValue() == Error.UnsupportedCriticalExtension -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun parseEntryInvalidReasonCrl() {
        // Parsing a CRL that includes a revoked entry that has an unknown revocation reason shouldn't
        // error up-front since the problem is with a revoked entry.
        val crl = Base64.decode("MIIBmDCCAR8CAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgFpoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val borrowedCrl = BorrowedCertRevocationList.fromDer(crl).unwrap()
        run {
            // Parsing the CRL as an owned CRL should error since it will process the revoked certs.
            val res = borrowedCrl.toOwned()
            check(when {
                res is Result.Err && res.errValue() == Error.UnsupportedRevocationReason -> true
                else -> false
            })
        }
        // But searching for a serial should error due to the revoked cert with the unknown reason.
        val crl1: CertRevocationList = borrowedCrl.into()
        val res1 = crl1.findSerial(REVOKED_SERIAL)
        check(when {
            res1 is Result.Err && res1.errValue() == Error.UnsupportedRevocationReason -> true
            else -> false
        })
    }

    @kotlin.test.Test
    public fun parseEntryInvalidityDateCrl() {
        // Parsing a CRL that includes a revoked entry that has an invalidity date ext shouldn't error
        // and we should find the expected revoked cert with an invalidity date.
        val crl = Base64.decode("MIIBsDCCATcCAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowQTA/AggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAkMAoGA1UdFQQDCgEBMBYGA1UdGAQPFw0yMjEwMTAxOTEyMDdaoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val borrowedCrl = BorrowedCertRevocationList.fromDer(crl).expect("unexpected err parsing CRL")
        run {
            val crl1: CertRevocationList = CertRevocationList.from(borrowedCrl.toOwned().unwrap())
            check(crl1.findSerial(REVOKED_SERIAL).unwrap()!!.invalidityDate != null)
        }
        val crl2: CertRevocationList = borrowedCrl.into()
        check(crl2.findSerial(REVOKED_SERIAL).unwrap()!!.invalidityDate != null)
    }

    @kotlin.test.Test
    public fun parseEntryIndirectIssuerCrl() {
        // Parsing a CRL that includes a revoked entry that has a issuer certificate extension
        // shouldn't error up-front - we expect the error to be surfaced when we iterate the revoked
        // certs.
        val crl = Base64.decode("MIIBtDCCATsCAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowRTBDAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAoMAoGA1UdFQQDCgEBMBoGA1UdHQQTExFib2d1cy1wbGFjZWhvbGRlcqB6MHgwHwYDVR0jBBgwFoAUAdq7esslII5eedb5lkIvAkEpB74wEQYDVR0UBAoCCBcczj3kgrphMEIGA1UdHAEB/wQ4MDagMaAvhi1odHRwOi8vYy5ib3VsZGVyLnRlc3QvNjYyODM3NTY5MTM1ODgyODgvMC5jcmyBAf8wCgYIKoZIzj0EAwMDZwAwZAIwLw5CFJ02GryeofOtOjA8hYdrsP3BfjlZzOLBPJ1HRstF2INIRn20eDGPpEcUUGsiAjBXkD6XKSK9M4F6T+pVF1NK3C0r2rbmnkEla9uJxo2ez8tL3PeMNJ+4nWfMI3ufvzM=").map { it.toUByte() }
        val borrowedCrl = BorrowedCertRevocationList.fromDer(crl).unwrap()
        run {
            // Building an owned CRL should error up front since it will process the revoked certs.
            val res = borrowedCrl.toOwned()
            check(when {
                res is Result.Err && res.errValue() == Error.UnsupportedIndirectCrl -> true
                else -> false
            })
        }
        val crl1: CertRevocationList = borrowedCrl.into()
        val res1 = crl1.findSerial(REVOKED_SERIAL)
        check(when {
            res1 is Result.Err && res1.errValue() == Error.UnsupportedIndirectCrl -> true
            else -> false
        })
    }
}
