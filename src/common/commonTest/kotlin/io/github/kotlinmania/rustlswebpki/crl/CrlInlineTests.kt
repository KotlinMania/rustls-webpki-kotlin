package io.github.kotlinmania.rustlswebpki.crl

import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlswebpki.crl.types.BorrowedCertRevocationList
import kotlin.io.encoding.Base64

public class CrlInlineTests {
    // redundant clone, cloneOnCopy allowed to verify derived traits.
    @kotlin.test.Test
    public fun testRevocationOptsBuilder() {
        // Trying to build a RevocationOptionsBuilder w/o CRLs should err.
        val result = RevocationOptionsBuilder.new(listOf())
        check(when {
            result is Result.Err -> true
            else -> false
        })
        // The CrlsRequired error should be debug and clone when alloc is enabled.
        run {
            val err = result.unwrapErr()
            println("${err.clone()}")
        }
        // It should be possible to build a revocation options builder with defaults.
        val crl = Base64.decode("MIIBmDCCAR8CAQEwCgYIKoZIzj0EAwMwSTELMAkGA1UEBhMCWFgxFTATBgNVBAoTDEJvdWxkZXIgVGVzdDEjMCEGA1UEAxMaKFRFU1QpIEVsZWdhbnQgRWxlcGhhbnQgRTEXDTIyMTAxMDIwMTIwN1oXDTIyMTAxOTIwMTIwNlowKTAnAggDrlHbURVaPBcNMjIxMDEwMTkxMjA3WjAMMAoGA1UdFQQDCgEBoHoweDAfBgNVHSMEGDAWgBQB2rt6yyUgjl551vmWQi8CQSkHvjARBgNVHRQECgIIFxzOPeSCumEwQgYDVR0cAQH/BDgwNqAxoC+GLWh0dHA6Ly9jLmJvdWxkZXIudGVzdC82NjI4Mzc1NjkxMzU4ODI4OC8wLmNybIEB/zAKBggqhkjOPQQDAwNnADBkAjAvDkIUnTYavJ6h8606MDyFh2uw/cF+OVnM4sE8nUdGy0XYg0hGfbR4MY+kRxRQayICMFeQPpcpIr0zgXpP6lUXU0rcLSvatuaeQSVr24nGjZ7Py0vc94w0n7idZ8wje5+/Mw==").map { it.toUByte() }
        val crl1 = BorrowedCertRevocationList.fromDer(crl).unwrap().into()
        val crls = listOf(crl1)
        val builder = RevocationOptionsBuilder.new(crls).unwrap()
        run {
            // The builder should be debug, and clone when alloc is enabled
            println("$builder")
            builder.clone()
        }
        val opts = builder.build()
        check(opts.depth == RevocationCheckDepth.Chain)
        check(opts.statusPolicy == UnknownStatusPolicy.Deny)
        check(opts.expirationPolicy == ExpirationPolicy.Ignore)
        check(opts.crls.size == 1)
        // It should be possible to build a revocation options builder with custom depth.
        val opts1 =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .build()
        check(opts1.depth == RevocationCheckDepth.EndEntity)
        check(opts1.statusPolicy == UnknownStatusPolicy.Deny)
        check(opts1.expirationPolicy == ExpirationPolicy.Ignore)
        check(opts1.crls.size == 1)
        // It should be possible to build a revocation options builder that allows unknown
        // revocation status.
        val opts2 =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check(opts2.depth == RevocationCheckDepth.Chain)
        check(opts2.statusPolicy == UnknownStatusPolicy.Allow)
        check(opts2.expirationPolicy == ExpirationPolicy.Ignore)
        check(opts2.crls.size == 1)
        // It should be possible to specify both depth and unknown status policy together.
        val opts3 =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .withDepth(RevocationCheckDepth.EndEntity)
                .build()
        check(opts3.depth == RevocationCheckDepth.EndEntity)
        check(opts3.statusPolicy == UnknownStatusPolicy.Allow)
        check(opts3.expirationPolicy == ExpirationPolicy.Ignore)
        check(opts3.crls.size == 1)
        // The same should be true for explicitly forbidding unknown status.
        val opts4 =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Deny)
                .withDepth(RevocationCheckDepth.EndEntity)
                .build()
        check(opts4.depth == RevocationCheckDepth.EndEntity)
        check(opts4.statusPolicy == UnknownStatusPolicy.Deny)
        check(opts4.expirationPolicy == ExpirationPolicy.Ignore)
        check(opts4.crls.size == 1)
        // It should be possible to build a revocation options builder that allows unknown
        // revocation status.
        val opts5 =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withExpirationPolicy(ExpirationPolicy.Enforce)
                .build()
        check(opts5.depth == RevocationCheckDepth.Chain)
        check(opts5.statusPolicy == UnknownStatusPolicy.Deny)
        check(opts5.expirationPolicy == ExpirationPolicy.Enforce)
        check(opts5.crls.size == 1)
        // Built revocation options should be debug and clone when alloc is enabled.
        run {
            println("${opts5.clone()}")
        }
    }
}
