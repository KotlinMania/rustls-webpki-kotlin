// port-lint: source alg_tests.rs
package io.github.kotlinmania.rustlswebpki.algtests

import io.github.kotlinmania.base64.engine.Engine
import io.github.kotlinmania.base64.engine.generalpurpose.GeneralPurpose
import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.io.util.Lines
import io.github.kotlinmania.rustlang.alloc.io.util.lines
import io.github.kotlinmania.rustlang.alloc.io.util.next
import io.github.kotlinmania.rustlang.alloc.string.RustAllocString
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.str.fromUtf8
import io.github.kotlinmania.rustlswebpki.SUPPORTED_ALGORITHMS_IN_TESTS
import io.github.kotlinmania.rustlswebpki.der.Tag
import io.github.kotlinmania.rustlswebpki.der.bitStringWithNoUnusedBits
import io.github.kotlinmania.rustlswebpki.der.expectTag
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.signeddata.SignedData
import io.github.kotlinmania.rustlswebpki.signeddata.verifySignedData
import io.github.kotlinmania.rustlswebpki.verifycert.Budget
import io.github.kotlinmania.untrusted.Input

// Note: The expected results need to be modified for SHA-1 deprecation.
internal fun testVerifySignedData(fileContents: List<UByte>): Result<Unit, Error> {
    val tsd = parseTestSignedData(fileContents)
    val spkiValue = Input.from(tsd.spki)
    val spkiValue1 =
        spkiValue
            .readAll(Error.BadDer, { input ->
                expectTag(input, Tag.Sequence)
            })
            .unwrap()
    // we can't use `parseSignedData` because it requires `data`
    // to be an ASN.1 SEQUENCE, and that isn't the case with
    // Chromium's test data. Note: The test data set should be
    // expanded with SEQUENCE-wrapped data so that we can actually
    // test `parseSignedData`.
    val algorithm = Input.from(tsd.algorithm)
    val algorithm1 = algorithm.readAll(Error.TrailingData(DerTypeId.SignatureAlgorithm), { input -> expectTag(input, Tag.Sequence) }).unwrap()
    val signature = Input.from(tsd.signature)
    val signature1 =
        signature
            .readAll(Error.TrailingData(DerTypeId.Signature), { input ->
                bitStringWithNoUnusedBits(input)
            })
            .unwrap()
    val signedData = SignedData(data = Input.from(tsd.data), algorithm = algorithm1, signature = signature1)
    return verifySignedData(SUPPORTED_ALGORITHMS_IN_TESTS, spkiValue1, signedData, Budget.default())
}

internal fun testVerifySignedDataSignatureOuter(fileContents: List<UByte>): Result<Unit, Error> {
    val tsd = parseTestSignedData(fileContents)
    val signature = Input.from(tsd.signature)
    when (val tryResult = signature.readAll(Error.TrailingData(DerTypeId.Signature), { input ->
        bitStringWithNoUnusedBits(input)
    })) {
        is Result.Ok<*, *> -> tryResult.okValue()
        is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue())
    }
    return Result.Ok<Unit, Error>(Unit)
}

internal fun testParseSpkiBadOuter(fileContents: List<UByte>): Result<Unit, Error> {
    val tsd = parseTestSignedData(fileContents)
    val spki = Input.from(tsd.spki)
    when (val tryResult = spki.readAll(Error.BadDer, { input ->
        expectTag(input, Tag.Sequence)
    })) {
        is Result.Ok<*, *> -> tryResult.okValue()
        is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue())
    }
    return Result.Ok<Unit, Error>(Unit)
}

public open class TestSignedData internal constructor(
    spkiCtorArg: Vec<UByte, Global>,
    dataCtorArg: Vec<UByte, Global>,
    algorithmCtorArg: Vec<UByte, Global>,
    signatureCtorArg: Vec<UByte, Global>,
) {
    public var spki: Vec<UByte, Global> = spkiCtorArg
        internal set

    public var data: Vec<UByte, Global> = dataCtorArg
        internal set

    public var algorithm: Vec<UByte, Global> = algorithmCtorArg
        internal set

    public var signature: Vec<UByte, Global> = signatureCtorArg
        internal set

    public companion object {
        public operator fun invoke(
            spki: Vec<UByte, Global>,
            data: Vec<UByte, Global>,
            algorithm: Vec<UByte, Global>,
            signature: Vec<UByte, Global>,
        ): TestSignedData = TestSignedData(
            spkiCtorArg = spki,
            dataCtorArg = data,
            algorithmCtorArg = algorithm,
            signatureCtorArg = signature,
        )
    }
}

internal fun parseTestSignedData(fileContents: List<UByte>): TestSignedData {
    val lines = fromUtf8(fileContents).unwrap().lines()
    val spki = readPemSection(lines, "PUBLIC KEY")
    val algorithm = readPemSection(lines, "ALGORITHM")
    val data = readPemSection(lines, "DATA")
    val signature = readPemSection(lines, "SIGNATURE")
    return TestSignedData(spki = spki, data = data, algorithm = algorithm, signature = signature)
}

internal fun readPemSection(lines: Lines, sectionName: String): Vec<UByte, Global> {
    // Skip comments and header
    val beginSection = RustAllocString.from("-----BEGIN $sectionName-----")
    while (true) {
        val line = lines.next()!!
        if (line == beginSection) {
            break
        }
    }
    val base64 = RustAllocString.new()
    val endSection = RustAllocString.from("-----END $sectionName-----")
    while (true) {
        val line1 = lines.next()!!
        if (line1 == endSection) {
            break
        }
        base64.pushStr(line1)
    }
    return GeneralPurpose.STANDARD.decode(base64).unwrap()
}
