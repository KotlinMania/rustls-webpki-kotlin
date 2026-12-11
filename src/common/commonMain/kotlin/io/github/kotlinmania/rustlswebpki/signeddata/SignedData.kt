// port-lint: source signed_data.rs
package io.github.kotlinmania.rustlswebpki.signeddata

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.core.mem.NativeHandleTypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import io.github.kotlinmania.rustlswebpki.der.FromDer
import io.github.kotlinmania.rustlswebpki.der.Tag
import io.github.kotlinmania.rustlswebpki.der.bitStringWithNoUnusedBits
import io.github.kotlinmania.rustlswebpki.der.expectTag
import io.github.kotlinmania.rustlswebpki.der.expectTagAndGetValueLimited
import io.github.kotlinmania.rustlswebpki.der.readAll
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.error.UnsupportedSignatureAlgorithmContext
import io.github.kotlinmania.rustlswebpki.error.UnsupportedSignatureAlgorithmForPublicKeyContext
import io.github.kotlinmania.rustlswebpki.verifycert.Budget
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

/**
 * X.509 certificates and related items that are signed are almost always
 * encoded in the format "tbs||signatureAlgorithm||signature". This structure
 * captures this pattern as an owned data type.
 */
public open class OwnedSignedData internal constructor(
    dataCtorArg: Vec<UByte, Global>,
    algorithmCtorArg: Vec<UByte, Global>,
    signatureCtorArg: Vec<UByte, Global>,
) {
    /**
     * The signed data. This would be `tbsCertificate` in the case of an X.509
     * certificate, `tbsResponseData` in the case of an OCSP response, `tbsCertList`
     * in the case of a CRL, and the data nested in the `digitally - signed` construct for
     * TLS 1.2 signed data.
     */
    public var data: Vec<UByte, Global> = dataCtorArg
        internal set

    /**
     * The value of the `AlgorithmIdentifier`. This would be
     * `signatureAlgorithm` in the case of an X.509 certificate, OCSP
     * response or CRL. This would have to be synthesized in the case of TLS 1.2
     * signed data, since TLS does not identify algorithms by ASN.1 OIDs.
     */
    public var algorithm: Vec<UByte, Global> = algorithmCtorArg
        internal set

    /**
     * The value of the signature. This would be `signature` in an X.509
     * certificate, OCSP response or CRL. This would be the value of
     * `DigitallySigned.signature` for TLS 1.2 signed data.
     */
    public var signature: Vec<UByte, Global> = signatureCtorArg
        internal set

    public open fun clone(): OwnedSignedData = OwnedSignedData(data, algorithm, signature)

    override fun toString(): String = "OwnedSignedData(data=$data, algorithm=$algorithm, signature=$signature)"

    /**
     * Return a borrowed [SignedData] from the owned representation.
     */
    public open fun borrow(): SignedData = SignedData(data = Input.from(this.data), algorithm = Input.from(this.algorithm), signature = Input.from(this.signature))

    public companion object {
        public operator fun invoke(
            data: Vec<UByte, Global>,
            algorithm: Vec<UByte, Global>,
            signature: Vec<UByte, Global>,
        ): OwnedSignedData = OwnedSignedData(
            dataCtorArg = data,
            algorithmCtorArg = algorithm,
            signatureCtorArg = signature,
        )
    }
}

/**
 * X.509 certificates and related items that are signed are almost always
 * encoded in the format "tbs||signatureAlgorithm||signature". This structure
 * captures this pattern.
 */
public open class SignedData(
    /**
     * The signed data. This would be `tbsCertificate` in the case of an X.509
     * certificate, `tbsResponseData` in the case of an OCSP response, `tbsCertList`
     * in the case of a CRL, and the data nested in the `digitally - signed` construct for
     * TLS 1.2 signed data.
     */
    public var data: Input,
    /**
     * The value of the `AlgorithmIdentifier`. This would be
     * `signatureAlgorithm` in the case of an X.509 certificate, OCSP
     * response or CRL. This would have to be synthesized in the case of TLS 1.2
     * signed data, since TLS does not identify algorithms by ASN.1 OIDs.
     */
    public var algorithm: Input,
    /**
     * The value of the signature. This would be `signature` in an X.509
     * certificate, OCSP response or CRL. This would be the value of
     * `DigitallySigned.signature` for TLS 1.2 signed data.
     */
    public var signature: Input,
) {
    override fun toString(): String = "SignedData(data=$data, algorithm=$algorithm, signature=$signature)"

    /**
     * Convert the borrowed signed data to an [OwnedSignedData].
     */
    public open fun toOwned(): OwnedSignedData = OwnedSignedData(data = this.data.asSliceLessSafe().toVec(), algorithm = this.algorithm.asSliceLessSafe().toVec(), signature = this.signature.asSliceLessSafe().toVec())

    public companion object {
        /**
         * Parses the concatenation of "tbs||signatureAlgorithm||signature" that
         * is common in the X.509 certificate and OCSP response syntaxes.
         *
         * X.509 Certificates (RFC 5280) look like this:
         *
         * ```kotlin
         * Certificate(SEQUENCE) { tbsCertificate TBSCertificate, signatureAlgorithm AlgorithmIdentifier, signatureValue BIT STRING }
         * ```
         *
         * OCSP responses (RFC 6960) look like this:
         * ```kotlin
         * BasicOCSPResponse { tbsResponseData ResponseData, signatureAlgorithm AlgorithmIdentifier, signature BIT STRING, certs[0] EXPLICIT SEQUENCE OF Certificate OPTIONAL }
         * ```
         *
         * Note that this function does NOT parse the outermost `SEQUENCE` or the
         * `certs` value.
         *
         * The return value's first component is the contents of
         * `tbsCertificate`/`tbsResponseData`; the second component is a `SignedData`
         * structure that can be passed to `verifySignedData`.
         *
         * The provided sizeLimit will enforce the largest possible outermost `SEQUENCE` this
         * function will read.
         */
        public fun fromDer(der: Reader, sizeLimit: Int): Result<Pair<Input, SignedData>, Error> {
            val (data, tbs) =
                when (val tryResult = der.readPartial({ input ->
                    expectTagAndGetValueLimited(input, Tag.Sequence, sizeLimit)
                })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<Input, SignedData>, Error>(tryResult.errValue()) }
            val algorithm = when (val tryResult = expectTag(der, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<Input, SignedData>, Error>(tryResult.errValue()) }
            val signature = when (val tryResult = bitStringWithNoUnusedBits(der)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Pair<Input, SignedData>, Error>(tryResult.errValue()) }
            return Result.Ok<Pair<Input, SignedData>, Error>(Pair(tbs, SignedData(data = data, algorithm = algorithm, signature = signature)))
        }
    }
}

/**
 * Verify `signedData` using the public key in the DER-encoded
 * SubjectPublicKeyInfo `spki` using one of the algorithms in
 * `supportedAlgorithms`.
 *
 * The algorithm is chosen based on the algorithm information encoded in the
 * algorithm identifiers in `publicKey` and `signedData.algorithm`. The
 * ordering of the algorithms in `supportedAlgorithms` does not really matter,
 * but generally more common algorithms should go first, as it is scanned
 * linearly for matches.
 */
public fun verifySignedData(supportedAlgorithms: List<SignatureVerificationAlgorithm>, spkiValue: Input, signedData: SignedData, budget: Budget): Result<Unit, Error> {
    when (val tryResult = budget.consumeSignature()) {
        is Result.Ok<*, *> -> tryResult.okValue()
        is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue())
    }
    // We need to verify the signature in `signedData` using the public key
    // in `publicKey`. In order to know which *ring* signature verification
    // algorithm to use, we need to know the public key algorithm (ECDSA,
    // RSA PKCS#1, etc.), the curve (if applicable), and the digest algorithm.
    // `signedData` identifies only the public key algorithm and the digest
    // algorithm, and `publicKey` identifies only the public key algorithm and
    // the curve (if any). Thus, we have to combine information from both
    // inputs to figure out which `ring.signature.VerificationAlgorithm` to
    // use to verify the signature.
    //
    // This is all further complicated by the fact that we don't have any
    // implicit knowledge about any algorithms or identifiers, since all of
    // that information is encoded in `supportedAlgorithms.` In particular, we
    // avoid hard-coding any of that information so that (link-time) dead code
    // elimination will work effectively in eliminating code for unused
    // algorithms.
    // Parse the signature.
    //
    var invalidForPublicKey = null
    for (supportedAlg in supportedAlgorithms.filter({ alg -> alg.signatureAlgId().asRef() == signedData.algorithm.asSliceLessSafe() })) {
        run {
            val matchVal = verifySignature(supportedAlg, spkiValue, signedData.data, signedData.signature)
            when {
                matchVal is Result.Err && matchVal.errValue() is Error.UnsupportedSignatureAlgorithmForPublicKeyContext -> {
                    val errValueVal = matchVal.errValue()
                    val (cx) = errValueVal as Error.UnsupportedSignatureAlgorithmForPublicKeyContext
                    invalidForPublicKey = cx
                    continue
                }
                else -> {
                    val result = matchVal
                    return result
                }
            }
        }
    }
    if (invalidForPublicKey != null) {
        val cx1 = invalidForPublicKey
        return Result.Err<Unit, Error>(Error.UnsupportedSignatureAlgorithmForPublicKeyContext(cx1))
    }
    return Result.Err<Unit, Error>(Error.UnsupportedSignatureAlgorithmContext(UnsupportedSignatureAlgorithmContext(signatureAlgorithmId = signedData.algorithm.asSliceLessSafe().toVec(), supportedAlgorithms = Vec.from(supportedAlgorithms.map({ alg -> alg.signatureAlgId() }).toList(), NativeHandleTypeLayout<AlgorithmIdentifier>()))))
}

public fun verifySignature(signatureAlg: SignatureVerificationAlgorithm, spkiValue: Input, msg: Input, signature: Input): Result<Unit, Error> {
    val spki = when (val tryResult = readAll<SubjectPublicKeyInfo>(spkiValue, SubjectPublicKeyInfo.TYPE_ID, { wArg0 -> SubjectPublicKeyInfo.fromDer(wArg0) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
    if (signatureAlg.publicKeyAlgId().asRef() != spki.algorithmIdValue.asSliceLessSafe()) {
        return Result.Err<Unit, Error>(Error.UnsupportedSignatureAlgorithmForPublicKeyContext(UnsupportedSignatureAlgorithmForPublicKeyContext(signatureAlgorithmId = signatureAlg.signatureAlgId().asRef().toVec(), publicKeyAlgorithmId = spki.algorithmIdValue.asSliceLessSafe().toVec())))
    }
    return signatureAlg.verifySignature(spki.keyValue.asSliceLessSafe(), msg.asSliceLessSafe(), signature.asSliceLessSafe()).mapErr({ Error.InvalidSignatureForPublicKey })
}

public open class SubjectPublicKeyInfo(
    public var algorithmIdValue: Input,
    public var keyValue: Input,
) : FromDer<SubjectPublicKeyInfo> {
    public override fun fromDer(reader: Reader): Result<SubjectPublicKeyInfo, Error> = Companion.fromDer(reader)

    public override val TYPE_ID: DerTypeId
        get() = Companion.TYPE_ID

    public companion object {
        // Parse the public key into an algorithm OID, an optional curve OID, and the
        // key value. The caller needs to check whether these match the
        // `PublicKeyAlgorithm` for the `SignatureVerificationAlgorithm` that is matched when
        // parsing the signature.
        public fun fromDer(reader: Reader): Result<SubjectPublicKeyInfo, Error> {
            val algorithmIdValue = when (val tryResult = expectTag(reader, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SubjectPublicKeyInfo, Error>(tryResult.errValue()) }
            val keyValue = when (val tryResult = bitStringWithNoUnusedBits(reader)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<SubjectPublicKeyInfo, Error>(tryResult.errValue()) }
            return Result.Ok<SubjectPublicKeyInfo, Error>(SubjectPublicKeyInfo(algorithmIdValue = algorithmIdValue, keyValue = keyValue))
        }

        public val TYPE_ID: DerTypeId = DerTypeId.SubjectPublicKeyInfo
    }
}
