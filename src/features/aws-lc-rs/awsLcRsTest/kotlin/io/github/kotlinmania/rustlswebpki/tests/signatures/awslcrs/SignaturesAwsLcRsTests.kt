// port-lint: tests tests/signatures.rs
package io.github.kotlinmania.rustlswebpki.tests.signatures.awslcrs

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import io.github.kotlinmania.rustlspkitypes.SubjectPublicKeyInfoDer
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.ECDSA_P256_SHA256
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.ECDSA_P256_SHA384
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.ECDSA_P384_SHA256
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.ECDSA_P384_SHA384
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.ECDSA_P521_SHA256
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.ECDSA_P521_SHA384
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.ECDSA_P521_SHA512
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.ED25519
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.RSA_PKCS1_2048_8192_SHA256
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.RSA_PKCS1_2048_8192_SHA384
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.RSA_PKCS1_2048_8192_SHA512
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.RSA_PKCS1_3072_8192_SHA384
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.RSA_PSS_2048_8192_SHA256_LEGACY_KEY
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.RSA_PSS_2048_8192_SHA384_LEGACY_KEY
import io.github.kotlinmania.rustlswebpki.awslcrsalgs.RSA_PSS_2048_8192_SHA512_LEGACY_KEY
import io.github.kotlinmania.rustlswebpki.endentity.EndEntityCert
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.rpkentity.RawPublicKeyEntity
import kotlin.io.encoding.Base64

internal fun checkSig(ee: List<UByte>, alg: SignatureVerificationAlgorithm, message: List<UByte>, signature: List<UByte>): Result<Unit, Error> {
    val ee1 = CertificateDer.from(ee)
    val cert = EndEntityCert.tryFrom(ee1).unwrap()
    return cert.verifySignature(alg, message, signature)
}

internal fun checkSigRpk(spki: List<UByte>, alg: SignatureVerificationAlgorithm, message: List<UByte>, signature: List<UByte>): Result<Unit, Error> {
    val spki1 = SubjectPublicKeyInfoDer.from(spki)
    val rpk = RawPublicKeyEntity.tryFrom(spki1).unwrap()
    return rpk.verifySignature(alg, message, signature)
}

public class SignaturesAwsLcRsTests {
    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha512GoodSignature() {
        val ee = Base64.decode("MIICTDCCATSgAwIBAgIUYs2lqB5CGUYyKe3d4s1XXFo4lXswDQYJKoZIhvcNAQELBQAwHDEaMBgGA1UECgwRZWNkc2FfcDUyMSBpc3N1ZXIwHhcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWjAaMRgwFgYDVQQKDA9lY2RzYV9wNTIxIHRlc3QwgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAAU+/WloOLJ3R7R5/z9nSD41+gxK744IcTdKxTEed4m5HuyVKOGPL/ofDYAjAAkoNlLNZ/Hpcf/Ov04y8P/ee3m9wHvO047vUVWrinEpxbxn2Uxq/bRKBQlb7wbm0EWXOV/fS6gPUBNhjDe6dGQo9Bthu/NSB0hYYbG506WtK3X5uHBTKMQMA4wDAYDVR0TAQH/BAIwADANBgkqhkiG9w0BAQsFAAOCAQEArhivMOZGgDbbXLOtwg4Qj1Wk9TTCmjcBUw+jvM2aYamP4Of3tl1+oOjX5Yl6HHZ2AT3G1nEst/BifH/1TJa1xSx1TIu0fL4wIu9G75diq4Lhe1oVGhWmW3Bdih4B2rmbhTvyqSQGsTPJY28wwlgEmo/xvKzWK06rjj/gVNiXJgsBpFQItovuhpselI8RPiHP4UwFMuQJiCG7fr3M2CGeewDRZAREVqWrqE+sHf+H5t0yYHoTfmX2VmyzLfCcSwvtK3HMkvwripsaVlyK+Bl6cKJUQSJiH6CQCBdu2Nxa/d/Ez9WrXpLP6JYnXk1iaRTLhcxOcebm7oV09MR4L4KM5Q==").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGIAkIBsU9tRpvOx1THfBBoC5DrBLz+mq3w4dAdaWrCxq/8GYNNrRpgmz8lnAjr89fD5tFDj7VCwnlyHxyQmcDyn36f+gcCQgH2fthJ0beG/K8+iz4uPY7ycjcfVUPDdPF4MMp2R659O4krSaTl9g6EWAnv0ZSzlkAinXQU0TOxMGCplYHIN61bZw==").map { it.toUByte() }
        check((checkSig(ee, ECDSA_P521_SHA512, message, signature)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha512GoodSignatureRpk() {
        val rpk = Base64.decode("MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQAFPv1paDiyd0e0ef8/Z0g+NfoMSu+OCHE3SsUxHneJuR7slSjhjy/6Hw2AIwAJKDZSzWfx6XH/zr9OMvD/3nt5vcB7ztOO71FVq4pxKcW8Z9lMav20SgUJW+8G5tBFlzlf30uoD1ATYYw3unRkKPQbYbvzUgdIWGGxudOlrSt1+bhwUw=").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGIAkIBsU9tRpvOx1THfBBoC5DrBLz+mq3w4dAdaWrCxq/8GYNNrRpgmz8lnAjr89fD5tFDj7VCwnlyHxyQmcDyn36f+gcCQgH2fthJ0beG/K8+iz4uPY7ycjcfVUPDdPF4MMp2R659O4krSaTl9g6EWAnv0ZSzlkAinXQU0TOxMGCplYHIN61bZw==").map { it.toUByte() }
        check((checkSigRpk(rpk, ECDSA_P521_SHA512, message, signature)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha512DetectsBadSignature() {
        val ee = Base64.decode("MIICTDCCATSgAwIBAgIUYs2lqB5CGUYyKe3d4s1XXFo4lXswDQYJKoZIhvcNAQELBQAwHDEaMBgGA1UECgwRZWNkc2FfcDUyMSBpc3N1ZXIwHhcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWjAaMRgwFgYDVQQKDA9lY2RzYV9wNTIxIHRlc3QwgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAAU+/WloOLJ3R7R5/z9nSD41+gxK744IcTdKxTEed4m5HuyVKOGPL/ofDYAjAAkoNlLNZ/Hpcf/Ov04y8P/ee3m9wHvO047vUVWrinEpxbxn2Uxq/bRKBQlb7wbm0EWXOV/fS6gPUBNhjDe6dGQo9Bthu/NSB0hYYbG506WtK3X5uHBTKMQMA4wDAYDVR0TAQH/BAIwADANBgkqhkiG9w0BAQsFAAOCAQEArhivMOZGgDbbXLOtwg4Qj1Wk9TTCmjcBUw+jvM2aYamP4Of3tl1+oOjX5Yl6HHZ2AT3G1nEst/BifH/1TJa1xSx1TIu0fL4wIu9G75diq4Lhe1oVGhWmW3Bdih4B2rmbhTvyqSQGsTPJY28wwlgEmo/xvKzWK06rjj/gVNiXJgsBpFQItovuhpselI8RPiHP4UwFMuQJiCG7fr3M2CGeewDRZAREVqWrqE+sHf+H5t0yYHoTfmX2VmyzLfCcSwvtK3HMkvwripsaVlyK+Bl6cKJUQSJiH6CQCBdu2Nxa/d/Ez9WrXpLP6JYnXk1iaRTLhcxOcebm7oV09MR4L4KM5Q==").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGHAkIB2L10xFs338uYccJTzSsZLWPqGuAq2qxstQr3h8tjkmE+Qs0H3frMycNIA8BoWkYoNVRg1C/HZK1hbu9NAN5rSloCQTecT9OoCDs0y38SxNESbeZEuuq9UzIa70vVoYqjXWBPhjknJ7jQnVigz1ugFAsJ7HWYDQ6gqNL9WN0ZWnzGrDzF").map { it.toUByte() }
        check((checkSig(ee, ECDSA_P521_SHA512, message, signature)).rustEquals(Result.Err<Unit, Error>(Error.InvalidSignatureForPublicKey)))
    }

    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha512DetectsBadSignatureRpk() {
        val rpk = Base64.decode("MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQAFPv1paDiyd0e0ef8/Z0g+NfoMSu+OCHE3SsUxHneJuR7slSjhjy/6Hw2AIwAJKDZSzWfx6XH/zr9OMvD/3nt5vcB7ztOO71FVq4pxKcW8Z9lMav20SgUJW+8G5tBFlzlf30uoD1ATYYw3unRkKPQbYbvzUgdIWGGxudOlrSt1+bhwUw=").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGHAkIB2L10xFs338uYccJTzSsZLWPqGuAq2qxstQr3h8tjkmE+Qs0H3frMycNIA8BoWkYoNVRg1C/HZK1hbu9NAN5rSloCQTecT9OoCDs0y38SxNESbeZEuuq9UzIa70vVoYqjXWBPhjknJ7jQnVigz1ugFAsJ7HWYDQ6gqNL9WN0ZWnzGrDzF").map { it.toUByte() }
        check((checkSigRpk(rpk, ECDSA_P521_SHA512, message, signature)).rustEquals(Result.Err<Unit, Error>(Error.InvalidSignatureForPublicKey)))
    }

    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha256GoodSignature() {
        val ee = Base64.decode("MIICTDCCATSgAwIBAgIUYs2lqB5CGUYyKe3d4s1XXFo4lXswDQYJKoZIhvcNAQELBQAwHDEaMBgGA1UECgwRZWNkc2FfcDUyMSBpc3N1ZXIwHhcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWjAaMRgwFgYDVQQKDA9lY2RzYV9wNTIxIHRlc3QwgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAAU+/WloOLJ3R7R5/z9nSD41+gxK744IcTdKxTEed4m5HuyVKOGPL/ofDYAjAAkoNlLNZ/Hpcf/Ov04y8P/ee3m9wHvO047vUVWrinEpxbxn2Uxq/bRKBQlb7wbm0EWXOV/fS6gPUBNhjDe6dGQo9Bthu/NSB0hYYbG506WtK3X5uHBTKMQMA4wDAYDVR0TAQH/BAIwADANBgkqhkiG9w0BAQsFAAOCAQEArhivMOZGgDbbXLOtwg4Qj1Wk9TTCmjcBUw+jvM2aYamP4Of3tl1+oOjX5Yl6HHZ2AT3G1nEst/BifH/1TJa1xSx1TIu0fL4wIu9G75diq4Lhe1oVGhWmW3Bdih4B2rmbhTvyqSQGsTPJY28wwlgEmo/xvKzWK06rjj/gVNiXJgsBpFQItovuhpselI8RPiHP4UwFMuQJiCG7fr3M2CGeewDRZAREVqWrqE+sHf+H5t0yYHoTfmX2VmyzLfCcSwvtK3HMkvwripsaVlyK+Bl6cKJUQSJiH6CQCBdu2Nxa/d/Ez9WrXpLP6JYnXk1iaRTLhcxOcebm7oV09MR4L4KM5Q==").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGIAkIBJ8HlBHoXO9IBQg0YTFr+4FpS36KZKmI+eWqT/6/4eaLVYnTEqLh5I5wBnRziYOcQJ4cFZiZXCaLSkwi91yPBz6oCQgHrA10R+9DJfCcZyzHSiPuEfcNXR15domM/Dawta4Dv40zkwk8jnEaJEA40Kahdcvn3Dt7RyqtuMZYaNolPdvAmJg==").map { it.toUByte() }
        check((checkSig(ee, ECDSA_P521_SHA256, message, signature)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha256GoodSignatureRpk() {
        val rpk = Base64.decode("MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQAFPv1paDiyd0e0ef8/Z0g+NfoMSu+OCHE3SsUxHneJuR7slSjhjy/6Hw2AIwAJKDZSzWfx6XH/zr9OMvD/3nt5vcB7ztOO71FVq4pxKcW8Z9lMav20SgUJW+8G5tBFlzlf30uoD1ATYYw3unRkKPQbYbvzUgdIWGGxudOlrSt1+bhwUw=").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGIAkIBJ8HlBHoXO9IBQg0YTFr+4FpS36KZKmI+eWqT/6/4eaLVYnTEqLh5I5wBnRziYOcQJ4cFZiZXCaLSkwi91yPBz6oCQgHrA10R+9DJfCcZyzHSiPuEfcNXR15domM/Dawta4Dv40zkwk8jnEaJEA40Kahdcvn3Dt7RyqtuMZYaNolPdvAmJg==").map { it.toUByte() }
        check((checkSigRpk(rpk, ECDSA_P521_SHA256, message, signature)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha256DetectsBadSignature() {
        val ee = Base64.decode("MIICTDCCATSgAwIBAgIUYs2lqB5CGUYyKe3d4s1XXFo4lXswDQYJKoZIhvcNAQELBQAwHDEaMBgGA1UECgwRZWNkc2FfcDUyMSBpc3N1ZXIwHhcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWjAaMRgwFgYDVQQKDA9lY2RzYV9wNTIxIHRlc3QwgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAAU+/WloOLJ3R7R5/z9nSD41+gxK744IcTdKxTEed4m5HuyVKOGPL/ofDYAjAAkoNlLNZ/Hpcf/Ov04y8P/ee3m9wHvO047vUVWrinEpxbxn2Uxq/bRKBQlb7wbm0EWXOV/fS6gPUBNhjDe6dGQo9Bthu/NSB0hYYbG506WtK3X5uHBTKMQMA4wDAYDVR0TAQH/BAIwADANBgkqhkiG9w0BAQsFAAOCAQEArhivMOZGgDbbXLOtwg4Qj1Wk9TTCmjcBUw+jvM2aYamP4Of3tl1+oOjX5Yl6HHZ2AT3G1nEst/BifH/1TJa1xSx1TIu0fL4wIu9G75diq4Lhe1oVGhWmW3Bdih4B2rmbhTvyqSQGsTPJY28wwlgEmo/xvKzWK06rjj/gVNiXJgsBpFQItovuhpselI8RPiHP4UwFMuQJiCG7fr3M2CGeewDRZAREVqWrqE+sHf+H5t0yYHoTfmX2VmyzLfCcSwvtK3HMkvwripsaVlyK+Bl6cKJUQSJiH6CQCBdu2Nxa/d/Ez9WrXpLP6JYnXk1iaRTLhcxOcebm7oV09MR4L4KM5Q==").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGHAkFhMF0MtEU8LAUDLa70QKNbXWuXqlyIgAZoIRDdTGXU4lKK1BCqmrq4r0lDdUWpyeh+PLMZrnvY3uv2i4Q/akxkSQJCAR59Rbn9BQoGxBo9ArPakLOCuyDis+hRgG8B90+u4ISrY/3POWuiPFAuzQgA+RcmYKqNwaBm6k60wDg4XGjI6wqt").map { it.toUByte() }
        check((checkSig(ee, ECDSA_P521_SHA256, message, signature)).rustEquals(Result.Err<Unit, Error>(Error.InvalidSignatureForPublicKey)))
    }

    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha256DetectsBadSignatureRpk() {
        val rpk = Base64.decode("MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQAFPv1paDiyd0e0ef8/Z0g+NfoMSu+OCHE3SsUxHneJuR7slSjhjy/6Hw2AIwAJKDZSzWfx6XH/zr9OMvD/3nt5vcB7ztOO71FVq4pxKcW8Z9lMav20SgUJW+8G5tBFlzlf30uoD1ATYYw3unRkKPQbYbvzUgdIWGGxudOlrSt1+bhwUw=").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGHAkFhMF0MtEU8LAUDLa70QKNbXWuXqlyIgAZoIRDdTGXU4lKK1BCqmrq4r0lDdUWpyeh+PLMZrnvY3uv2i4Q/akxkSQJCAR59Rbn9BQoGxBo9ArPakLOCuyDis+hRgG8B90+u4ISrY/3POWuiPFAuzQgA+RcmYKqNwaBm6k60wDg4XGjI6wqt").map { it.toUByte() }
        check((checkSigRpk(rpk, ECDSA_P521_SHA256, message, signature)).rustEquals(Result.Err<Unit, Error>(Error.InvalidSignatureForPublicKey)))
    }

    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha384GoodSignature() {
        val ee = Base64.decode("MIICTDCCATSgAwIBAgIUYs2lqB5CGUYyKe3d4s1XXFo4lXswDQYJKoZIhvcNAQELBQAwHDEaMBgGA1UECgwRZWNkc2FfcDUyMSBpc3N1ZXIwHhcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWjAaMRgwFgYDVQQKDA9lY2RzYV9wNTIxIHRlc3QwgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAAU+/WloOLJ3R7R5/z9nSD41+gxK744IcTdKxTEed4m5HuyVKOGPL/ofDYAjAAkoNlLNZ/Hpcf/Ov04y8P/ee3m9wHvO047vUVWrinEpxbxn2Uxq/bRKBQlb7wbm0EWXOV/fS6gPUBNhjDe6dGQo9Bthu/NSB0hYYbG506WtK3X5uHBTKMQMA4wDAYDVR0TAQH/BAIwADANBgkqhkiG9w0BAQsFAAOCAQEArhivMOZGgDbbXLOtwg4Qj1Wk9TTCmjcBUw+jvM2aYamP4Of3tl1+oOjX5Yl6HHZ2AT3G1nEst/BifH/1TJa1xSx1TIu0fL4wIu9G75diq4Lhe1oVGhWmW3Bdih4B2rmbhTvyqSQGsTPJY28wwlgEmo/xvKzWK06rjj/gVNiXJgsBpFQItovuhpselI8RPiHP4UwFMuQJiCG7fr3M2CGeewDRZAREVqWrqE+sHf+H5t0yYHoTfmX2VmyzLfCcSwvtK3HMkvwripsaVlyK+Bl6cKJUQSJiH6CQCBdu2Nxa/d/Ez9WrXpLP6JYnXk1iaRTLhcxOcebm7oV09MR4L4KM5Q==").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGHAkFOGPBb0VhUgMzIEezFSW+85AuyL0RpmmzBHt+WPmZ7mUGtwXAfXMzIiTf2lEsxf7YZiYF+XvRDZP0AQia3QbI1QAJCAWPYQlGyoqQye+BmmMyc+6OfB85UInrgbvsXeJXu1JZOdcqOII136rVS/IoCbRAERdjvJJXpmbPGRh5CLHy6dKqJ").map { it.toUByte() }
        check((checkSig(ee, ECDSA_P521_SHA384, message, signature)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha384GoodSignatureRpk() {
        val rpk = Base64.decode("MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQAFPv1paDiyd0e0ef8/Z0g+NfoMSu+OCHE3SsUxHneJuR7slSjhjy/6Hw2AIwAJKDZSzWfx6XH/zr9OMvD/3nt5vcB7ztOO71FVq4pxKcW8Z9lMav20SgUJW+8G5tBFlzlf30uoD1ATYYw3unRkKPQbYbvzUgdIWGGxudOlrSt1+bhwUw=").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGHAkFOGPBb0VhUgMzIEezFSW+85AuyL0RpmmzBHt+WPmZ7mUGtwXAfXMzIiTf2lEsxf7YZiYF+XvRDZP0AQia3QbI1QAJCAWPYQlGyoqQye+BmmMyc+6OfB85UInrgbvsXeJXu1JZOdcqOII136rVS/IoCbRAERdjvJJXpmbPGRh5CLHy6dKqJ").map { it.toUByte() }
        check((checkSigRpk(rpk, ECDSA_P521_SHA384, message, signature)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha384DetectsBadSignature() {
        val ee = Base64.decode("MIICTDCCATSgAwIBAgIUYs2lqB5CGUYyKe3d4s1XXFo4lXswDQYJKoZIhvcNAQELBQAwHDEaMBgGA1UECgwRZWNkc2FfcDUyMSBpc3N1ZXIwHhcNODYxMjIzMDE1OTExWhcNODYxMjIzMDIwMDExWjAaMRgwFgYDVQQKDA9lY2RzYV9wNTIxIHRlc3QwgZswEAYHKoZIzj0CAQYFK4EEACMDgYYABAAU+/WloOLJ3R7R5/z9nSD41+gxK744IcTdKxTEed4m5HuyVKOGPL/ofDYAjAAkoNlLNZ/Hpcf/Ov04y8P/ee3m9wHvO047vUVWrinEpxbxn2Uxq/bRKBQlb7wbm0EWXOV/fS6gPUBNhjDe6dGQo9Bthu/NSB0hYYbG506WtK3X5uHBTKMQMA4wDAYDVR0TAQH/BAIwADANBgkqhkiG9w0BAQsFAAOCAQEArhivMOZGgDbbXLOtwg4Qj1Wk9TTCmjcBUw+jvM2aYamP4Of3tl1+oOjX5Yl6HHZ2AT3G1nEst/BifH/1TJa1xSx1TIu0fL4wIu9G75diq4Lhe1oVGhWmW3Bdih4B2rmbhTvyqSQGsTPJY28wwlgEmo/xvKzWK06rjj/gVNiXJgsBpFQItovuhpselI8RPiHP4UwFMuQJiCG7fr3M2CGeewDRZAREVqWrqE+sHf+H5t0yYHoTfmX2VmyzLfCcSwvtK3HMkvwripsaVlyK+Bl6cKJUQSJiH6CQCBdu2Nxa/d/Ez9WrXpLP6JYnXk1iaRTLhcxOcebm7oV09MR4L4KM5Q==").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGIAkIAnGKn8AtfjvP9NR9MUEYAPRLwBl7cfaLaFtxda/RJJmdWyw5h+Pu4R9IUX7ZFOAsGB3/Bs/329WQxk9tE7hHPu8ICQgEV7tHxGLV7pmjbtvLO86ZvTNOONILLlT3zhAZTAeHnrQRERkC/Cc0LHGmynTyJsSxg2bsdOOxv6vD63yhi+gDGoA==").map { it.toUByte() }
        check((checkSig(ee, ECDSA_P521_SHA384, message, signature)).rustEquals(Result.Err<Unit, Error>(Error.InvalidSignatureForPublicKey)))
    }

    @kotlin.test.Test
    public fun ecdsaP521KeyAndEcdsaP521Sha384DetectsBadSignatureRpk() {
        val rpk = Base64.decode("MIGbMBAGByqGSM49AgEGBSuBBAAjA4GGAAQAFPv1paDiyd0e0ef8/Z0g+NfoMSu+OCHE3SsUxHneJuR7slSjhjy/6Hw2AIwAJKDZSzWfx6XH/zr9OMvD/3nt5vcB7ztOO71FVq4pxKcW8Z9lMav20SgUJW+8G5tBFlzlf30uoD1ATYYw3unRkKPQbYbvzUgdIWGGxudOlrSt1+bhwUw=").map { it.toUByte() }
        val message = Base64.decode("aGVsbG8gd29ybGQh").map { it.toUByte() }
        val signature = Base64.decode("MIGIAkIAnGKn8AtfjvP9NR9MUEYAPRLwBl7cfaLaFtxda/RJJmdWyw5h+Pu4R9IUX7ZFOAsGB3/Bs/329WQxk9tE7hHPu8ICQgEV7tHxGLV7pmjbtvLO86ZvTNOONILLlT3zhAZTAeHnrQRERkC/Cc0LHGmynTyJsSxg2bsdOOxv6vD63yhi+gDGoA==").map { it.toUByte() }
        check((checkSigRpk(rpk, ECDSA_P521_SHA384, message, signature)).rustEquals(Result.Err<Unit, Error>(Error.InvalidSignatureForPublicKey)))
    }
}
