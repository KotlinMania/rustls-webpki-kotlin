// port-lint: source crl/types.rs
package io.github.kotlinmania.rustlswebpki.crl.types

import io.github.kotlinmania.btree.BTreeMap
import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.alloc.vec.new
import io.github.kotlinmania.rustlang.core.mem.NativeHandleTypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.result.transpose
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.rustlswebpki.cert.lenientCertificateSerialNumber
import io.github.kotlinmania.rustlswebpki.crl.crlSignatureErr
import io.github.kotlinmania.rustlswebpki.der.BitStringFlags
import io.github.kotlinmania.rustlswebpki.der.CONSTRUCTED
import io.github.kotlinmania.rustlswebpki.der.CONTEXT_SPECIFIC
import io.github.kotlinmania.rustlswebpki.der.DerIterator
import io.github.kotlinmania.rustlswebpki.der.FromDer
import io.github.kotlinmania.rustlswebpki.der.MAX_DER_SIZE
import io.github.kotlinmania.rustlswebpki.der.Tag
import io.github.kotlinmania.rustlswebpki.der.bitStringFlags
import io.github.kotlinmania.rustlswebpki.der.endOfInputErr
import io.github.kotlinmania.rustlswebpki.der.expectTag
import io.github.kotlinmania.rustlswebpki.der.expectTagAndGetValueLimited
import io.github.kotlinmania.rustlswebpki.der.nested
import io.github.kotlinmania.rustlswebpki.der.nestedLimited
import io.github.kotlinmania.rustlswebpki.der.nestedOfMut
import io.github.kotlinmania.rustlswebpki.der.nonnegativeInteger
import io.github.kotlinmania.rustlswebpki.der.readAll
import io.github.kotlinmania.rustlswebpki.der.readTagAndGetValue
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.publicValuesEq
import io.github.kotlinmania.rustlswebpki.signeddata.OwnedSignedData
import io.github.kotlinmania.rustlswebpki.signeddata.SignedData
import io.github.kotlinmania.rustlswebpki.signeddata.verifySignedData
import io.github.kotlinmania.rustlswebpki.subjectname.GeneralName
import io.github.kotlinmania.rustlswebpki.verifycert.Budget
import io.github.kotlinmania.rustlswebpki.verifycert.PathNode
import io.github.kotlinmania.rustlswebpki.verifycert.Role
import io.github.kotlinmania.rustlswebpki.x509.DistributionPointName
import io.github.kotlinmania.rustlswebpki.x509.Extension
import io.github.kotlinmania.rustlswebpki.x509.UnknownExtensionPolicy
import io.github.kotlinmania.rustlswebpki.x509.rememberExtension
import io.github.kotlinmania.rustlswebpki.x509.setExtensionOnce
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

public typealias Item = Result<BorrowedRevokedCert, Error>

/**
 * A RFC 5280[^1] profile Certificate Revocation List (CRL).
 *
 * May be either an owned, or a borrowed representation.
 *
 * [^1]: <https://www.rfc-editor.org/rfc/rfc5280#section-5>
 */
public sealed class CertRevocationList {
    /**
     * An owned representation of a CRL.
     */
    public data class Owned(
        public var value: OwnedCertRevocationList,
    ) : CertRevocationList()

    /**
     * A borrowed representation of a CRL.
     */
    public data class Borrowed(
        public var value: BorrowedCertRevocationList,
    ) : CertRevocationList()

    /**
     * Return the DER encoded issuer of the CRL.
     */
    public open fun issuer(): List<UByte> =
        when (this) {
            is CertRevocationList.Owned -> {
                val (crl) = this
                crl.issuer.asRef()
            }
            is CertRevocationList.Borrowed -> {
                val (crl1) = this
                crl1.issuer.asSliceLessSafe()
            }
        }

    /**
     * Return the DER encoded issuing distribution point of the CRL, if any.
     */
    public open fun issuingDistributionPoint(): List<UByte>? =
        when (this) {
            is CertRevocationList.Owned -> {
                val (crl) = this
                crl.issuingDistributionPoint
            }
            is CertRevocationList.Borrowed -> {
                val (crl1) = this
                crl1.issuingDistributionPoint?.let({ idp -> idp.asSliceLessSafe() })
            }
        }

    /**
     * Try to find a revoked certificate in the CRL by DER encoded serial number. This
     * may yield an error if the CRL has malformed revoked certificates.
     */
    public open fun findSerial(serial: List<UByte>): Result<BorrowedRevokedCert?, Error> =
        when (this) {
            is CertRevocationList.Owned -> {
                val (crl) = this
                crl.findSerial(serial)
            }
            is CertRevocationList.Borrowed -> {
                val (crl1) = this
                crl1.findSerial(serial)
            }
        }

    /**
     * Returns true if the CRL can be considered authoritative for the given certificate.
     *
     * A CRL is considered authoritative for a certificate when:
     *   * The certificate issuer matches the CRL issuer and,
     *     * The certificate has no CRL distribution points, and the CRL has no issuing distribution
     *       point extension.
     *     * Or, the certificate has no CRL distribution points, but the the CRL has an issuing
     *       distribution point extension with a scope that includes the certificate.
     *     * Or, the certificate has CRL distribution points, and the CRL has an issuing
     *       distribution point extension with a scope that includes the certificate, and at least
     *       one distribution point full name is a URI type general name that can also be found in
     *       the CRL issuing distribution point full name general name sequence.
     *     * Or, the certificate has CRL distribution points, and the CRL has no issuing
     *       distribution point extension.
     *
     * In all other circumstances the CRL is not considered authoritative.
     */
    public open fun authoritative(path: PathNode): Boolean {
        // In all cases we require that the authoritative CRL have the same issuer
        // as the certificate. Recall we do not support indirect CRLs.
        if (this.issuer() != path.cert.issuer()) {
            return false
        }
        val crlIdp2 =
            when (val matchVal = this.issuingDistributionPoint()) {
                // If the CRL has no issuing distribution point we assume the CRL scope
                // to be "everything" and consider the CRL authoritative for the cert based on the
                // issuer matching. We do not need to consider the certificate's CRL distribution point
                // extension (see also https://github.com/rustls/webpki/issues/228).
                null -> {
                    return true
                }
                // If the CRL has an issuing distribution point, parse it so we can consider its scope
                // and compare against the cert CRL distribution points, if present.
                else -> {
                    val crlIdp = matchVal
                    run {
                        val matchVal1 = IssuingDistributionPoint.fromDer(Input.from(crlIdp))
                        when (matchVal1) { is Result.Ok<*, *> -> {
                            val crlIdp1 = matchVal1.okValue()
                            crlIdp1
                        }; is Result.Err<*, *> -> {
                            return false
                        } }
                    }
                }
            }
        return crlIdp2.authoritativeFor(path)
    }

    /**
     * Verify the CRL signature using the issuer certificate and a list of supported signature
     * verification algorithms, consuming signature operations from the [Budget].
     */
    public open fun verifySignature(supportedSigAlgs: List<SignatureVerificationAlgorithm>, issuerSpki: Input, budget: Budget): Result<Unit, Error> =
        verifySignedData(supportedSigAlgs, issuerSpki, when (this) {
            is CertRevocationList.Owned -> {
                val (crl) = this
                crl.signedData.borrow()
            }
            is CertRevocationList.Borrowed -> {
                val (crl1) = this
                SignedData(data = crl1.signedData.data, algorithm = crl1.signedData.algorithm, signature = crl1.signedData.signature)
            }
        }, budget).mapErr({ crlSignatureErr(it) })

    /**
     * Checks the verification time is before the time in the CRL nextUpdate field.
     */
    public open fun checkExpiration(time: UnixTime): Result<Unit, Error> {
        val nextUpdate =
            when (this) {
                is CertRevocationList.Owned -> {
                    val (crl) = this
                    crl.nextUpdate
                }
                is CertRevocationList.Borrowed -> {
                    val (crl1) = this
                    crl1.nextUpdate
                }
            }
        if (time >= nextUpdate) {
            return Result.Err<Unit, Error>(Error.CrlExpired(time = time, nextUpdate = nextUpdate))
        }
        return Result.Ok<Unit, Error>(Unit)
    }

    public companion object {
        public fun from(crl: OwnedCertRevocationList): CertRevocationList = CertRevocationList.Owned(crl)

        public fun from(crl: BorrowedCertRevocationList): CertRevocationList = CertRevocationList.Borrowed(crl)
    }
}

/**
 * Owned representation of a RFC 5280[^1] profile Certificate Revocation List (CRL).
 *
 * [^1]: <https://www.rfc-editor.org/rfc/rfc5280#section-5>
 */
public open class OwnedCertRevocationList internal constructor(
    revokedCertsCtorArg: BTreeMap<Vec<UByte, Global>, OwnedRevokedCert>,
    issuerCtorArg: Vec<UByte, Global>,
    issuingDistributionPointCtorArg: Vec<UByte, Global>?,
    public var signedData: OwnedSignedData,
    public var nextUpdate: UnixTime,
) {
    /**
     * A map of the revoked certificates contained in then CRL, keyed by the DER encoding
     * of the revoked cert's serial number.
     */
    public var revokedCerts: BTreeMap<Vec<UByte, Global>, OwnedRevokedCert> = revokedCertsCtorArg
        internal set

    public var issuer: Vec<UByte, Global> = issuerCtorArg
        internal set

    public var issuingDistributionPoint: Vec<UByte, Global>? = issuingDistributionPointCtorArg
        internal set

    public open fun clone(): OwnedCertRevocationList = OwnedCertRevocationList(revokedCerts, issuer, issuingDistributionPoint, signedData, nextUpdate)

    override fun toString(): String = "OwnedCertRevocationList(revokedCerts=$revokedCerts, issuer=$issuer, issuingDistributionPoint=$issuingDistributionPoint, signedData=$signedData, nextUpdate=$nextUpdate)"

    public open fun findSerial(serial: List<UByte>): Result<BorrowedRevokedCert?, Error> {
        // note: this is infallible for the owned representation because we process all
        // revoked certificates at the time of construction to build the `revokedCerts` map,
        // returning any encountered errors at that time.
        return Result.Ok<BorrowedRevokedCert?, Error>(this.revokedCerts.get(serial)?.let({ ownedRevokedCert -> ownedRevokedCert.borrow() }))
    }

    public companion object {
        public operator fun invoke(
            revokedCerts: BTreeMap<Vec<UByte, Global>, OwnedRevokedCert>,
            issuer: Vec<UByte, Global>,
            issuingDistributionPoint: Vec<UByte, Global>?,
            signedData: OwnedSignedData,
            nextUpdate: UnixTime,
        ): OwnedCertRevocationList = OwnedCertRevocationList(
            revokedCertsCtorArg = revokedCerts,
            issuerCtorArg = issuer,
            issuingDistributionPointCtorArg = issuingDistributionPoint,
            signedData = signedData,
            nextUpdate = nextUpdate,
        )

        /**
         * Try to parse the given bytes as a RFC 5280[^1] profile Certificate Revocation List (CRL).
         *
         * Webpki does not support:
         *   * CRL versions other than version 2.
         *   * CRLs missing the next update field.
         *   * CRLs missing certificate revocation list extensions.
         *   * Delta CRLs.
         *   * CRLs larger than (2^32)-1 bytes in size.
         *
         * See [BorrowedCertRevocationList.fromDer] for more details.
         *
         * [^1]: <https://www.rfc-editor.org/rfc/rfc5280#section-5>
         */
        public fun fromDer(crlDer: List<UByte>): Result<OwnedCertRevocationList, Error> {
            return when (val tryResult = BorrowedCertRevocationList.fromDer(crlDer)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<OwnedCertRevocationList, Error>(tryResult.errValue()) }.toOwned()
        }
    }
}

/**
 * Borrowed representation of a RFC 5280[^1] profile Certificate Revocation List (CRL).
 *
 * [^1]: <https://www.rfc-editor.org/rfc/rfc5280#section-5>
 */
public open class BorrowedCertRevocationList(
    /**
     * A `SignedData` structure that can be passed to `verifySignedData`.
     */
    public var signedData: SignedData,
    /**
     * Identifies the entity that has signed and issued this
     * CRL.
     */
    public var issuer: Input,
    /**
     * An optional CRL extension that identifies the CRL distribution point and scope for the CRL.
     */
    public var issuingDistributionPoint: Input?,
    /**
     * List of certificates revoked by the issuer in this CRL.
     */
    public var revokedCerts: Input,
    public var nextUpdate: UnixTime,
) : FromDer<BorrowedCertRevocationList> {
    override fun toString(): String = "BorrowedCertRevocationList(signedData=$signedData, issuer=$issuer, issuingDistributionPoint=$issuingDistributionPoint, revokedCerts=$revokedCerts, nextUpdate=$nextUpdate)"

    /**
     * Convert the CRL to an [OwnedCertRevocationList]. This may error if any of the revoked
     * certificates in the CRL are malformed or contain unsupported features.
     */
    public open fun toOwned(): Result<OwnedCertRevocationList, Error> {
        // Parse and collect the CRL's revoked cert entries, ensuring there are no errors. With
        // the full set in-hand, create a lookup map by serial number for fast revocation checking.
        val revokedCerts = when (val tryResult = run<Result<Vec<*, Global>, Error>> { val collectAcc = Vec.new<*>(NativeHandleTypeLayout()); for (collectItem in this.intoIter()) { when (collectItem) { is Result.Ok<*, *> -> collectAcc.push(collectItem.okValue()); is Result.Err<*, *> -> return@run Result.Err<Vec<*, Global>, Error>(collectItem.errValue()) } }; Result.Ok<Vec<*, Global>, Error>(collectAcc) }) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<OwnedCertRevocationList, Error>(tryResult.errValue()) }.iter().map({ revokedCert -> Pair(revokedCert.serialNumber.toVec(), revokedCert.toOwned()) }).collect<BTreeMap>()
        return Result.Ok<OwnedCertRevocationList, Error>(OwnedCertRevocationList(signedData = this.signedData.toOwned(), issuer = this.issuer.asSliceLessSafe().toVec(), issuingDistributionPoint = this.issuingDistributionPoint?.let({ idp -> idp.asSliceLessSafe().toVec() }), revokedCerts = revokedCerts, nextUpdate = this.nextUpdate))
    }

    public open fun rememberExtension(extension: Extension): Result<Unit, Error> {
        return io.github.kotlinmania.rustlswebpki.x509.rememberExtension(extension, UnknownExtensionPolicy.default(), closure@{ id ->
            when (id) {
                // id-ce-cRLNumber 2.5.29.20 - RFC 5280 §5.2.3
                20u.toUByte() -> {
                    // RFC 5280 §5.2.3:
                    // CRL verifiers MUST be able to handle CRLNumber values
                    // up to 20 octets.  Conforming CRL issuers MUST NOT use CRLNumber
                    // values longer than 20 octets.
                    //
                    when (val tryResult = extension.value.readAll(Error.InvalidCrlNumber, closure1@{ der ->
                        val crlNumber = when (val tryResult = nonnegativeInteger(der).mapErr({ Error.InvalidCrlNumber })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure1 Result.Err(tryResult.errValue()) }.asSliceLessSafe()
                        if (crlNumber.len() <= 20) {
                            Result.Ok(crlNumber)
                        } else {
                            Result.Err(Error.InvalidCrlNumber)
                        }
                    })) {
                        is Result.Ok<*, *> -> tryResult.okValue()
                        is Result.Err<*, *> -> return@closure Result.Err<Unit, Error>(tryResult.errValue())
                    }
                    // We enforce the cRLNumber is sensible, but don't retain the value for use.
                    Result.Ok<Unit, Error>(Unit)
                }
                // id-ce-deltaCRLIndicator 2.5.29.27 - RFC 5280 §5.2.4
                // We explicitly do not support delta CRLs.
                27u.toUByte() -> Result.Err<Unit, Error>(Error.UnsupportedDeltaCrl)
                // id-ce-issuingDistributionPoint 2.5.29.28 - RFC 5280 §5.2.4
                // We recognize the extension and retain its value for use.
                28u.toUByte() -> {
                    setExtensionOnce(this.issuingDistributionPoint, { Result.Ok<T, Error>(extension.value) })
                }
                // id-ce-authorityKeyIdentifier 2.5.29.35 - RFC 5280 §5.2.1, §4.2.1.1
                // We recognize the extension but don't retain its value for use.
                35u.toUByte() -> Result.Ok<Unit, Error>(Unit)
                // Unsupported extension
                else -> extension.unsupported(UnknownExtensionPolicy.default())
            }
        })
    }

    public open fun findSerial(serial: List<UByte>): Result<BorrowedRevokedCert?, Error> {
        for (revokedCertResult in this.intoIter()) {
            val revokedCert = when (val tryResult = revokedCertResult) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<BorrowedRevokedCert?, Error>(tryResult.errValue()) }
            if (revokedCert.serialNumber.eq(serial)) {
                return Result.Ok<BorrowedRevokedCert?, Error>(revokedCert)
            }
        }
        return Result.Ok<BorrowedRevokedCert?, Error>(null)
    }

    public override fun fromDer(reader: Reader): Result<BorrowedCertRevocationList, Error> = Companion.fromDer(reader)

    public override val TYPE_ID: DerTypeId
        get() = Companion.TYPE_ID

    public open fun intoIter(): DerIterator<BorrowedRevokedCert> = DerIterator.new(this.revokedCerts)

    public companion object {
        /**
         * Try to parse the given bytes as a RFC 5280[^1] profile Certificate Revocation List (CRL).
         *
         * Webpki does not support:
         *   * CRL versions other than version 2.
         *   * CRLs missing the next update field.
         *   * CRLs missing certificate revocation list extensions.
         *   * Delta CRLs.
         *   * CRLs larger than (2^32)-1 bytes in size.
         *
         * [^1]: <https://www.rfc-editor.org/rfc/rfc5280#section-5>
         */
        public fun fromDer(crlDer: List<UByte>): Result<BorrowedCertRevocationList, Error> = readAll(Input.from(crlDer), BorrowedCertRevocationList.TYPE_ID, { wArg0 -> BorrowedCertRevocationList.fromDer(wArg0) })

        /**
         * Try to parse the given bytes as a RFC 5280[^1] profile Certificate Revocation List (CRL).
         *
         * Webpki does not support:
         *   * CRL versions other than version 2.
         *   * CRLs missing the next update field.
         *   * CRLs missing certificate revocation list extensions.
         *   * Delta CRLs.
         *   * CRLs larger than (2^32)-1 bytes in size.
         *
         * [^1]: <https://www.rfc-editor.org/rfc/rfc5280#section-5>
         */
        public fun fromDer(reader: Reader): Result<BorrowedCertRevocationList, Error> {
            val (tbsCertList, signedData) = when (val tryResult = nestedLimited(reader, Tag.Sequence, Error.TrailingData(BorrowedCertRevocationList.TYPE_ID), { signedDer -> SignedData.fromDer(signedDer, MAX_DER_SIZE) }, MAX_DER_SIZE)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<BorrowedCertRevocationList, Error>(tryResult.errValue()) }
            val crl =
                kotlin.run { val tryResult = tbsCertList.readAll(Error.BadDer, closure2@{ tbsCertList1 ->
                    // RFC 5280 §5.1.2.1:
                    // This optional field describes the version of the encoded CRL.  When
                    // extensions are used, as required by this profile, this field MUST be
                    // present and MUST specify version 2 (the integer value is 1).
                    // RFC 5280 §5.2:
                    // Conforming CRL issuers are REQUIRED to include the authority key
                    // identifier (Section 5.2.1) and the CRL number (Section 5.2.3)
                    // extensions in all CRLs issued.
                    // As a result of the above we parse this as a required section, not OPTIONAL.
                    // NOTE: Encoded value of version 2 is 1.
                    if (when (val tryResult = UByte.fromDer(tbsCertList1)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure2 Result.Err(tryResult.errValue()) } != 1) {
                        return@closure2 Result.Err(Error.UnsupportedCrlVersion)
                    }
                    // RFC 5280 §5.1.2.2:
                    // This field MUST contain the same algorithm identifier as the
                    // signatureAlgorithm field in the sequence CertificateList
                    val signature = when (val tryResult = expectTag(tbsCertList1, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure2 Result.Err(tryResult.errValue()) }
                    if (!publicValuesEq(signature, signedData.algorithm)) {
                        return@closure2 Result.Err(Error.SignatureAlgorithmMismatch)
                    }
                    // RFC 5280 §5.1.2.3:
                    // The issuer field MUST contain a non-empty X.500 distinguished name (DN).
                    val issuer = when (val tryResult = expectTag(tbsCertList1, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure2 Result.Err(tryResult.errValue()) }
                    // RFC 5280 §5.1.2.4:
                    // This field indicates the issue date of this CRL.  thisUpdate may be
                    // encoded as UTCTime or GeneralizedTime.
                    // We do not presently enforce the correct choice of UTCTime or GeneralizedTime based on
                    // whether the date is post 2050.
                    when (val tryResult = UnixTime.fromDer(tbsCertList1)) {
                        is Result.Ok<*, *> -> tryResult.okValue()
                        is Result.Err<*, *> -> return@closure2 Result.Err(tryResult.errValue())
                    }
                    // While OPTIONAL in the ASN.1 module, RFC 5280 §5.1.2.5 says:
                    // Conforming CRL issuers MUST include the nextUpdate field in all CRLs.
                    // We do not presently enforce the correct choice of UTCTime or GeneralizedTime based on
                    // whether the date is post 2050.
                    val nextUpdate = when (val tryResult = UnixTime.fromDer(tbsCertList1)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure2 Result.Err(tryResult.errValue()) }
                    // RFC 5280 §5.1.2.6:
                    // When there are no revoked certificates, the revoked certificates list
                    // MUST be absent
                    // Note(@cpu): Do we care to support empty CRLs if we don't support delta CRLs?
                    val revokedCerts =
                        if (tbsCertList1.peek(Tag.Sequence.into())) {
                            when (val tryResult = expectTagAndGetValueLimited(tbsCertList1, Tag.Sequence, MAX_DER_SIZE)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure2 Result.Err(tryResult.errValue()) }
                        } else {
                            Input.from(listOf())
                        }
                    var crl = BorrowedCertRevocationList(signedData = signedData, issuer = issuer, revokedCerts = revokedCerts, issuingDistributionPoint = null, nextUpdate = nextUpdate)
                    // RFC 5280 §5.1.2.7:
                    // This field may only appear if the version is 2 (Section 5.1.2.1).  If
                    // present, this field is a sequence of one or more CRL extensions.
                    // RFC 5280 §5.2:
                    // Conforming CRL issuers are REQUIRED to include the authority key
                    // identifier (Section 5.2.1) and the CRL number (Section 5.2.3)
                    // extensions in all CRLs issued.
                    // As a result of the above we parse this as a required section, not OPTIONAL.
                    when (val tryResult = nested(tbsCertList1, Tag.ContextSpecificConstructed0, Error.MalformedExtensions, { tagged ->
                        nestedOfMut(tagged, Tag.Sequence, Tag.Sequence, Error.TrailingData(DerTypeId.CertRevocationListExtension), false, closure3@{ extension ->
                            // RFC 5280 §5.2:
                            // If a CRL contains a critical extension
                            // that the application cannot process, then the application MUST NOT
                            // use that CRL to determine the status of certificates.  However,
                            // applications may ignore unrecognized non-critical extensions.
                            crl.rememberExtension(when (val tryResult = Extension.fromDer(extension)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure3 Result.Err<R, Error>(tryResult.errValue()) })
                        })
                    })) {
                        is Result.Ok<*, *> -> tryResult.okValue()
                        is Result.Err<*, *> -> return@closure2 Result.Err(tryResult.errValue())
                    }
                    Result.Ok<BorrowedCertRevocationList, Error>(crl)
                }); when (tryResult) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<BorrowedCertRevocationList, Error>(tryResult.errValue()) } }
            // If an issuing distribution point extension is present, parse it up-front to validate
            // that it only uses well-formed and supported features.
            when (val matchVal = crl.issuingDistributionPoint) {
                null -> {}
                else -> {
                    val der = matchVal
                    when (val tryResult = IssuingDistributionPoint.fromDer(der)) {
                        is Result.Ok<*, *> -> tryResult.okValue()
                        is Result.Err<*, *> -> return Result.Err<BorrowedCertRevocationList, Error>(tryResult.errValue())
                    }
                }
            }
            return Result.Ok<BorrowedCertRevocationList, Error>(crl)
        }

        public val TYPE_ID: DerTypeId = DerTypeId.CertRevocationList
    }
}

public open class IssuingDistributionPoint(
    public var distributionPoint: Input?,
    public var onlyContainsUserCerts: Boolean,
    public var onlyContainsCaCerts: Boolean,
    public var onlySomeReasons: BitStringFlags?,
    public var indirectCrl: Boolean,
    public var onlyContainsAttributeCerts: Boolean,
) {
    /**
     * Return the distribution point names (if any).
     */
    public open fun names(): Result<DistributionPointName?, Error> = this.distributionPoint?.let({ input -> DistributionPointName.fromDer(Reader.new(input)) }).transpose()

    /**
     * Returns true if the CRL can be considered authoritative for the given certificate. We make
     * this determination using the certificate and CRL issuers, and the distribution point names
     * that may be present in extensions found on both.
     *
     * We consider the CRL authoritative for the certificate if the CRL issuing distribution point
     * has a scope that could include the cert and if the cert has CRL distribution points, that
     * at least one CRL DP has a valid distribution point full name where one of the general names
     * is a Uniform Resource Identifier (URI) general name that can also be found in the CRL
     * issuing distribution point.
     *
     * We do not consider:
     * * Distribution point names relative to an issuer.
     * * General names of a type other than URI.
     * * Malformed names or invalid IDP or CRL DP extensions.
     */
    public open fun authoritativeFor(node: PathNode): Boolean {
        check(!this.onlyContainsAttributeCerts)
        // We check this at time of parse.
        // Check that the scope of the CRL issuing distribution point could include the cert.
        if (this.onlyContainsCaCerts && node.role() != Role.Issuer || this.onlyContainsUserCerts && node.role() != Role.EndEntity) {
            return false
            // CRL scope excludes this cert's role.
        }
        val certDps1 =
            when (val matchVal = node.cert.crlDistributionPoints()) {
                // If the certificate has no distribution points, then the CRL can be authoritative
                // based on the issuer matching and the scope including the cert.
                null -> {
                    return true
                }
                else -> {
                    val certDps = matchVal
                    certDps
                }
            }
        for (certDp in certDps1) {
            val certDp1 = when (val tryResult = certDp) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> continue }
            // If the certificate CRL DP was for an indirect CRL, or a CRL
            // sharded by revocation reason, it can't match.
            if (certDp1.crlIssuer != null || certDp1.reasons != null) {
                continue
                // Indirect CRL or reason-partitioned DP, try next cert DP.
            }
            val dpGeneralNames = when (val tryResult1 = certDp1.names()) { is Result.Ok<*, *> -> tryResult1.okValue(); is Result.Err<*, *> -> continue }
            // At least one URI type name in the IDP full names must match a URI type name in the
            // DP full names.
            for (dpName in dpGeneralNames) {
                val dpUri1 =
                    when {
                        dpName is Result.Ok && dpName.okValue() is GeneralName.UniformResourceIdentifier -> {
                            val okValueVal = dpName.okValue()
                            val (dpUri) = okValueVal as GeneralName.UniformResourceIdentifier
                            dpUri
                        }
                        dpName is Result.Ok -> {
                            continue
                        }
                        // Not a URI type name, skip.
                        dpName is Result.Err -> {
                            continue
                        }
                        else -> error("unreachable")
                    }
                val idpGeneralNames = when (val tryResult2 = this.names()) { is Result.Ok<*, *> -> tryResult2.okValue(); is Result.Err<*, *> -> return false }
                for (idpName in idpGeneralNames) {
                    when {
                        idpName is GeneralName.UniformResourceIdentifier && dpUri1.asSliceLessSafe() == idpName.value.asSliceLessSafe() -> {
                            return true
                            // DP URI matches IDP URI.
                        }
                        else -> {
                            continue
                        }
                    }
                }
            }
        }
        return false
    }

    public companion object {
        public fun fromDer(der: Input): Result<IssuingDistributionPoint, Error> {
            val DISTRIBUTION_POINT_TAG: UByte = CONTEXT_SPECIFIC or CONSTRUCTED
            val ONLY_CONTAINS_USER_CERTS_TAG: UByte = CONTEXT_SPECIFIC or 1u.toUByte()
            val ONLY_CONTAINS_CA_CERTS_TAG: UByte = CONTEXT_SPECIFIC or 2u.toUByte()
            val ONLY_CONTAINS_SOME_REASONS_TAG: UByte = CONTEXT_SPECIFIC or 3u.toUByte()
            val INDIRECT_CRL_TAG: UByte = CONTEXT_SPECIFIC or 4u.toUByte()
            val ONLY_CONTAINS_ATTRIBUTE_CERTS_TAG: UByte = CONTEXT_SPECIFIC or 5u.toUByte()

            // Note: we can't use der.optionalBoolean here because the distribution point
            // booleans are context specific primitives and der.optionalBoolean expects
            // to unwrap a Tag.Boolean constructed value.
            fun decodeBool(value: Input): Result<Boolean, Error> {
                val reader = Reader.new(value)
                val value1 = when (val tryResult = reader.readByte().mapErr(::endOfInputErr)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Boolean, Error>(tryResult.errValue()) }
                if (!reader.atEnd()) {
                    return Result.Err<Boolean, Error>(Error.BadDer)
                }
                return when (value1) {
                    0xFF -> Result.Ok<Boolean, Error>(true)
                    0x00 -> Result.Ok<Boolean, Error>(false)
                    // non-conformant explicit encoding allowed for compat.
                    else -> Result.Err<Boolean, Error>(Error.BadDer)
                }
            }
            val result = IssuingDistributionPoint(distributionPoint = null, onlyContainsUserCerts = false, onlyContainsCaCerts = false, onlySomeReasons = null, indirectCrl = false, onlyContainsAttributeCerts = false)
            // RFC 5280 section §4.2.1.13:
            when (val tryResult = nested(Reader.new(der), Tag.Sequence, Error.TrailingData(DerTypeId.IssuingDistributionPoint), closure4@{ der1 ->
                while (!der1.atEnd()) {
                    val (tag, value) = when (val tryResult = readTagAndGetValue(der1)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure4 Result.Err<IssuingDistributionPoint, Error>(tryResult.errValue()) }
                    when (tag) {
                        DISTRIBUTION_POINT_TAG -> {
                            when (val tryResult = setExtensionOnce(result.distributionPoint, { Result.Ok<T, Error>(value) })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure4 Result.Err<IssuingDistributionPoint, Error>(tryResult.errValue()) }
                        }
                        ONLY_CONTAINS_USER_CERTS_TAG -> {
                            result.onlyContainsUserCerts = when (val tryResult = decodeBool(value)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure4 Result.Err<IssuingDistributionPoint, Error>(tryResult.errValue()) }
                        }
                        ONLY_CONTAINS_CA_CERTS_TAG -> {
                            result.onlyContainsCaCerts = when (val tryResult = decodeBool(value)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure4 Result.Err<IssuingDistributionPoint, Error>(tryResult.errValue()) }
                        }
                        ONLY_CONTAINS_SOME_REASONS_TAG -> {
                            when (val tryResult = setExtensionOnce(result.onlySomeReasons, {
                                bitStringFlags(value)
                            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure4 Result.Err<IssuingDistributionPoint, Error>(tryResult.errValue()) }
                        }
                        INDIRECT_CRL_TAG -> result.indirectCrl = when (val tryResult = decodeBool(value)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure4 Result.Err<IssuingDistributionPoint, Error>(tryResult.errValue()) }
                        ONLY_CONTAINS_ATTRIBUTE_CERTS_TAG -> {
                            result.onlyContainsAttributeCerts = when (val tryResult = decodeBool(value)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure4 Result.Err<IssuingDistributionPoint, Error>(tryResult.errValue()) }
                        }
                        else -> {
                            return@closure4 Result.Err<IssuingDistributionPoint, Error>(Error.BadDer)
                        }
                    }
                }
                Result.Ok<IssuingDistributionPoint, Error>(Unit)
            })) {
                is Result.Ok<*, *> -> tryResult.okValue()
                is Result.Err<*, *> -> return Result.Err<IssuingDistributionPoint, Error>(tryResult.errValue())
            }
            // RFC 5280 4.2.1.10:
            // Conforming CRLs issuers MUST set the onlyContainsAttributeCerts boolean to FALSE.
            if (result.onlyContainsAttributeCerts) {
                return Result.Err<IssuingDistributionPoint, Error>(Error.MalformedExtensions)
            }
            // We don't support indirect CRLs.
            if (result.indirectCrl) {
                return Result.Err<IssuingDistributionPoint, Error>(Error.UnsupportedIndirectCrl)
            }
            // We don't support CRLs partitioned by revocation reason.
            if (result.onlySomeReasons != null) {
                return Result.Err<IssuingDistributionPoint, Error>(Error.UnsupportedRevocationReasonsPartitioning)
            }
            return run {
                val matchVal = result.names()
                when {
                    matchVal is Result.Ok && matchVal.okValue() != null && matchVal.okValue() is DistributionPointName.FullName -> Result.Ok<IssuingDistributionPoint, Error>(result)
                    matchVal is Result.Ok && matchVal.okValue() != null && matchVal.okValue() == DistributionPointName.NameRelativeToCrlIssuer -> {
                        Result.Err<IssuingDistributionPoint, Error>(Error.UnsupportedCrlIssuingDistributionPoint)
                    }
                    matchVal is Result.Ok && matchVal.okValue() == null -> {
                        Result.Err<IssuingDistributionPoint, Error>(Error.UnsupportedCrlIssuingDistributionPoint)
                    }
                    matchVal is Result.Err -> Result.Err<IssuingDistributionPoint, Error>(Error.MalformedExtensions)
                    else -> error("unreachable")
                }
            }
        }
    }
}

/**
 * Owned representation of a RFC 5280[^1] profile Certificate Revocation List (CRL) revoked
 * certificate entry.
 *
 * Only available when the "alloc" feature is enabled.
 *
 * [^1]: <https://www.rfc-editor.org/rfc/rfc5280#section-5>
 */
public open class OwnedRevokedCert internal constructor(
    serialNumberCtorArg: Vec<UByte, Global>,
    /**
     * The date at which the CA processed the revocation.
     */
    public var revocationDate: UnixTime,
    /**
     * Identifies the reason for the certificate revocation. When absent, the revocation reason
     * is assumed to be RevocationReason.Unspecified. For consistency with other extensions
     * and to ensure only one revocation reason extension may be present we maintain this field
     * as optional instead of defaulting to unspecified.
     */
    public var reasonCode: RevocationReason?,
    /**
     * Provides the date on which it is known or suspected that the private key was compromised or
     * that the certificate otherwise became invalid. This date may be earlier than the revocation
     * date which is the date at which the CA processed the revocation.
     */
    public var invalidityDate: UnixTime?,
) {
    /**
     * Serial number of the revoked certificate.
     */
    public var serialNumber: Vec<UByte, Global> = serialNumberCtorArg
        internal set

    public open fun clone(): OwnedRevokedCert = OwnedRevokedCert(serialNumber, revocationDate, reasonCode, invalidityDate)

    override fun toString(): String = "OwnedRevokedCert(serialNumber=$serialNumber, revocationDate=$revocationDate, reasonCode=$reasonCode, invalidityDate=$invalidityDate)"

    /**
     * Convert the owned representation of this revoked cert to a borrowed version.
     */
    public open fun borrow(): BorrowedRevokedCert = BorrowedRevokedCert(serialNumber = this.serialNumber.asSlice(), revocationDate = this.revocationDate, reasonCode = this.reasonCode, invalidityDate = this.invalidityDate)

    public companion object {
        public operator fun invoke(
            serialNumber: Vec<UByte, Global>,
            revocationDate: UnixTime,
            reasonCode: RevocationReason?,
            invalidityDate: UnixTime?,
        ): OwnedRevokedCert = OwnedRevokedCert(
            serialNumberCtorArg = serialNumber,
            revocationDate = revocationDate,
            reasonCode = reasonCode,
            invalidityDate = invalidityDate,
        )
    }
}

/**
 * Borrowed representation of a RFC 5280[^1] profile Certificate Revocation List (CRL) revoked
 * certificate entry.
 *
 * [^1]: <https://www.rfc-editor.org/rfc/rfc5280#section-5>
 */
public open class BorrowedRevokedCert(
    /**
     * Serial number of the revoked certificate.
     */
    public var serialNumber: List<UByte>,
    /**
     * The date at which the CA processed the revocation.
     */
    public var revocationDate: UnixTime,
    /**
     * Identifies the reason for the certificate revocation. When absent, the revocation reason
     * is assumed to be RevocationReason.Unspecified. For consistency with other extensions
     * and to ensure only one revocation reason extension may be present we maintain this field
     * as optional instead of defaulting to unspecified.
     */
    public var reasonCode: RevocationReason?,
    /**
     * Provides the date on which it is known or suspected that the private key was compromised or
     * that the certificate otherwise became invalid. This date may be earlier than the revocation
     * date which is the date at which the CA processed the revocation.
     */
    public var invalidityDate: UnixTime?,
) : FromDer<BorrowedRevokedCert> {
    override fun toString(): String = "BorrowedRevokedCert(serialNumber=$serialNumber, revocationDate=$revocationDate, reasonCode=$reasonCode, invalidityDate=$invalidityDate)"

    /**
     * Construct an owned representation of the revoked certificate.
     */
    public open fun toOwned(): OwnedRevokedCert = OwnedRevokedCert(serialNumber = Vec.from(this.serialNumber), revocationDate = this.revocationDate, reasonCode = this.reasonCode, invalidityDate = this.invalidityDate)

    public open fun rememberExtension(extension: Extension): Result<Unit, Error> =
        io.github.kotlinmania.rustlswebpki.x509.rememberExtension(extension, UnknownExtensionPolicy.default(), { id ->
            when (id) {
                // id-ce-cRLReasons 2.5.29.21 - RFC 5280 §5.3.1.
                21u.toUByte() -> setExtensionOnce(this.reasonCode, { readAll(extension.value) })
                // id-ce-invalidityDate 2.5.29.24 - RFC 5280 §5.3.2.
                24u.toUByte() -> setExtensionOnce(this.invalidityDate, {
                    extension.value.readAll(Error.BadDer, UnixTime::fromDer)
                })
                // id-ce-certificateIssuer 2.5.29.29 - RFC 5280 §5.3.3.
                // This CRL entry extension identifies the certificate issuer associated
                // with an entry in an indirect CRL, that is, a CRL that has the
                // indirectCRL indicator set in its issuing distribution point
                // extension.
                // We choose not to support indirect CRLs and so turn this into a more specific
                // error rather than simply letting it fail as an unsupported critical extension.
                29u.toUByte() -> Result.Err<Unit, Error>(Error.UnsupportedIndirectCrl)
                // Unsupported extension
                else -> extension.unsupported(UnknownExtensionPolicy.default())
            }
        })

    public override fun fromDer(reader: Reader): Result<BorrowedRevokedCert, Error> = Companion.fromDer(reader)

    public override val TYPE_ID: DerTypeId
        get() = Companion.TYPE_ID

    public companion object {
        public fun fromDer(reader: Reader): Result<BorrowedRevokedCert, Error> {
            return nested(reader, Tag.Sequence, Error.TrailingData(DerTypeId.RevokedCertEntry), closure5@{ der ->
                // RFC 5280 §4.1.2.2:
                // Certificate users MUST be able to handle serialNumber values up to 20 octets.
                // Conforming CAs MUST NOT use serialNumber values longer than 20 octets.
                //
                // Note: Non-conforming CAs may issue certificates with serial numbers
                // that are negative or zero.  Certificate users SHOULD be prepared to
                // gracefully handle such certificates.
                // Like the handling in cert.rs we choose to be lenient here, not enforcing the length
                // of a CRL revoked certificate's serial number is less than 20 octets in encoded form.
                val serialNumber = when (val tryResult = lenientCertificateSerialNumber(der).mapErr({ Error.InvalidSerialNumber })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure5 Result.Err<BorrowedRevokedCert, Error>(tryResult.errValue()) }.asSliceLessSafe()
                val revocationDate = when (val tryResult = UnixTime.fromDer(der)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure5 Result.Err<BorrowedRevokedCert, Error>(tryResult.errValue()) }
                var revokedCert = BorrowedRevokedCert(serialNumber = serialNumber, revocationDate = revocationDate, reasonCode = null, invalidityDate = null)
                // RFC 5280 §5.3:
                // Support for the CRL entry extensions defined in this specification is
                // optional for conforming CRL issuers and applications.  However, CRL
                // issuers SHOULD include reason codes (Section 5.3.1) and invalidity
                // dates (Section 5.3.2) whenever this information is available.
                if (der.atEnd()) {
                    return@closure5 Result.Ok<BorrowedRevokedCert, Error>(revokedCert)
                }
                // It would be convenient to use der.nestedOfMut here to unpack a SEQUENCE of one or
                // more SEQUENCEs, however CAs have been mis-encoding the absence of extensions as an
                // empty SEQUENCE so we must be tolerant of that.
                val extSeq = when (val tryResult = expectTag(der, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure5 Result.Err<BorrowedRevokedCert, Error>(tryResult.errValue()) }
                if (extSeq.isEmpty()) {
                    return@closure5 Result.Ok<BorrowedRevokedCert, Error>(revokedCert)
                }
                var reader1 = Reader.new(extSeq)
                while (true) {
                    when (val tryResult = nested(reader1, Tag.Sequence, Error.TrailingData(DerTypeId.RevokedCertificateExtension), closure6@{ extDer ->
                        // RFC 5280 §5.3:
                        // If a CRL contains a critical CRL entry extension that the application cannot
                        // process, then the application MUST NOT use that CRL to determine the
                        // status of any certificates.  However, applications may ignore
                        // unrecognized non-critical CRL entry extensions.
                        revokedCert.rememberExtension(when (val tryResult = Extension.fromDer(extDer)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure6 Result.Err<BorrowedRevokedCert, Error>(tryResult.errValue()) })
                    })) {
                        is Result.Ok<*, *> -> tryResult.okValue()
                        is Result.Err<*, *> -> return@closure5 Result.Err<BorrowedRevokedCert, Error>(tryResult.errValue())
                    }
                    if (reader1.atEnd()) {
                        break
                    }
                }
                Result.Ok<BorrowedRevokedCert, Error>(revokedCert)
            })
        }

        public val TYPE_ID: DerTypeId = DerTypeId.RevokedCertificate
    }
}

// Not much to add above the code name.

/**
 * Identifies the reason a certificate was revoked.
 * See [RFC 5280 §5.3.1][1]
 *
 * [1]: <https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1>
 */
public sealed class RevocationReason(
    public val value: Int,
) : FromDer<RevocationReason> {
    /**
     * Unspecified should not be used, and is instead assumed by the absence of a RevocationReason
     * extension.
     */
    public data object Unspecified : RevocationReason(0)
    public data object KeyCompromise : RevocationReason(1)
    public data object CaCompromise : RevocationReason(2)
    public data object AffiliationChanged : RevocationReason(3)
    public data object Superseded : RevocationReason(4)
    public data object CessationOfOperation : RevocationReason(5)
    public data object CertificateHold : RevocationReason(6)

    // 7 is not used.

    /**
     * RemoveFromCrl only appears in delta CRLs that are unsupported.
     */
    public data object RemoveFromCrl : RevocationReason(8)
    public data object PrivilegeWithdrawn : RevocationReason(9)
    public data object AaCompromise : RevocationReason(10)

    public fun rustEquals(other: RevocationReason): Boolean = this == other

    public fun toByte(): Byte = value.toByte()

    public fun toUByte(): UByte = value.toUByte()

    public fun toShort(): Short = value.toShort()

    public fun toUShort(): UShort = value.toUShort()

    public fun toInt(): Int = value

    public fun toUInt(): UInt = value.toUInt()

    public fun toLong(): Long = value.toLong()

    public fun toULong(): ULong = value.toULong()

    public override fun fromDer(reader: Reader): Result<RevocationReason, Error> = Companion.fromDer(reader)

    public override val TYPE_ID: DerTypeId
        get() = Companion.TYPE_ID

    public companion object {
        /**
         * Return an iterator over all possible [RevocationReason] variants.
         */
        public fun iter(): Iterator<RevocationReason> =
            listOf(
                RevocationReason.Unspecified,
                RevocationReason.KeyCompromise,
                RevocationReason.CaCompromise,
                RevocationReason.AffiliationChanged,
                RevocationReason.Superseded,
                RevocationReason.CessationOfOperation,
                RevocationReason.CertificateHold,
                RevocationReason.RemoveFromCrl,
                RevocationReason.PrivilegeWithdrawn,
                RevocationReason.AaCompromise,
            )
                .intoIter()

        // RFC 5280 §5.3.1.
        public fun fromDer(reader: Reader): Result<RevocationReason, Error> {
            val input = when (val tryResult = expectTag(reader, Tag.Enum)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<RevocationReason, Error>(tryResult.errValue()) }
            return RevocationReason.tryFrom(when (val tryResult = input.readAll(Error.BadDer, { reason ->
                reason.readByte().mapErr({ Error.BadDer })
            })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<RevocationReason, Error>(tryResult.errValue()) })
        }

        public val TYPE_ID: DerTypeId = DerTypeId.RevocationReason

        public fun tryFrom(value: UByte): Result<RevocationReason, Error> {
            // See https://www.rfc-editor.org/rfc/rfc5280#section-5.3.1
            return when (value) {
                0u.toUByte() -> Result.Ok<RevocationReason, Error>(RevocationReason.Unspecified)
                1u.toUByte() -> Result.Ok<RevocationReason, Error>(RevocationReason.KeyCompromise)
                2u.toUByte() -> Result.Ok<RevocationReason, Error>(RevocationReason.CaCompromise)
                3u.toUByte() -> Result.Ok<RevocationReason, Error>(RevocationReason.AffiliationChanged)
                4u.toUByte() -> Result.Ok<RevocationReason, Error>(RevocationReason.Superseded)
                5u.toUByte() -> Result.Ok<RevocationReason, Error>(RevocationReason.CessationOfOperation)
                6u.toUByte() -> Result.Ok<RevocationReason, Error>(RevocationReason.CertificateHold)
                // 7 is not used.
                8u.toUByte() -> Result.Ok<RevocationReason, Error>(RevocationReason.RemoveFromCrl)
                9u.toUByte() -> Result.Ok<RevocationReason, Error>(RevocationReason.PrivilegeWithdrawn)
                10u.toUByte() -> Result.Ok<RevocationReason, Error>(RevocationReason.AaCompromise)
                else -> Result.Err<RevocationReason, Error>(Error.UnsupportedRevocationReason)
            }
        }
    }
}
