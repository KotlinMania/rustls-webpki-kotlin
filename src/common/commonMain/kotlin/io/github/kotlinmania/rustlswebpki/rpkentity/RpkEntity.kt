// port-lint: source rpk_entity.rs
package io.github.kotlinmania.rustlswebpki.rpkentity

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import io.github.kotlinmania.rustlspkitypes.SubjectPublicKeyInfoDer
import io.github.kotlinmania.rustlswebpki.der.Tag
import io.github.kotlinmania.rustlswebpki.der.expectTag
import io.github.kotlinmania.rustlswebpki.der.readAll
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.signeddata.SubjectPublicKeyInfo
import io.github.kotlinmania.untrusted.Input

/**
 * A Raw Public Key, used for connections using raw public keys as specified
 * in [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250).
 */
public open class RawPublicKeyEntity(
    public var inner: Input,
) {
    override fun toString(): String = "RawPublicKeyEntity(inner=$inner)"

    /**
     * Verifies the signature `signature` of message `msg` using a raw public key,
     * supporting RFC 7250.
     *
     * For more information on `signatureAlg` and `signature` see the documentation for [endEntity.EndEntityCert.verifySignature].
     */
    public open fun verifySignature(signatureAlg: SignatureVerificationAlgorithm, msg: List<UByte>, signature: List<UByte>): Result<Unit, Error> = io.github.kotlinmania.rustlswebpki.signeddata.verifySignature(signatureAlg, this.inner, Input.from(msg), Input.from(signature))

    public companion object {
        /**
         * Parse the ASN.1 DER-encoded SPKI encoding of the raw public key `spki`.
         * Since we are parsing a raw public key, we first strip the outer sequence tag.
         */
        public fun tryFrom(spki: SubjectPublicKeyInfoDer): Result<RawPublicKeyEntity, Error> {
            val input = Input.from(spki.asRef())
            val spki1 =
                when (val tryResult = input.readAll(Error.TrailingData(DerTypeId.SubjectPublicKeyInfo), closure@{ reader ->
                    val untaggedSpki = when (val tryResult = expectTag(reader, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue()) }
                    when (val tryResult = readAll<SubjectPublicKeyInfo>(untaggedSpki, SubjectPublicKeyInfo.TYPE_ID, { wArg0 -> SubjectPublicKeyInfo.fromDer(wArg0) })) {
                        is Result.Ok<*, *> -> tryResult.okValue()
                        is Result.Err<*, *> -> return@closure Result.Err(tryResult.errValue())
                    }
                    Result.Ok<Input, Error>(untaggedSpki)
                })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<RawPublicKeyEntity, Error>(tryResult.errValue()) }
            return Result.Ok<RawPublicKeyEntity, Error>(RawPublicKeyEntity(inner = spki1))
        }
    }
}
