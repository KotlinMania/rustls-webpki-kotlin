// port-lint: tests tests/revocation.rs
package io.github.kotlinmania.rustlswebpki.revocation

import io.github.kotlinmania.rcgen.CertifiedIssuer
import io.github.kotlinmania.rcgen.Issuer
import io.github.kotlinmania.rcgen.KeyIdMethod
import io.github.kotlinmania.rcgen.KeyUsagePurpose
import io.github.kotlinmania.rcgen.SerialNumber
import io.github.kotlinmania.rcgen.certificate.BasicConstraints
import io.github.kotlinmania.rcgen.certificate.Certificate
import io.github.kotlinmania.rcgen.certificate.CertificateParams
import io.github.kotlinmania.rcgen.certificate.CustomExtension
import io.github.kotlinmania.rcgen.certificate.DnType
import io.github.kotlinmania.rcgen.certificate.IsCa
import io.github.kotlinmania.rcgen.certificate.dateTimeYmd
import io.github.kotlinmania.rcgen.crl.CertificateRevocationListParams
import io.github.kotlinmania.rcgen.crl.CrlDistributionPoint
import io.github.kotlinmania.rcgen.crl.CrlIssuingDistributionPoint
import io.github.kotlinmania.rcgen.crl.RevocationReason
import io.github.kotlinmania.rcgen.crl.RevokedCertParams
import io.github.kotlinmania.rcgen.keypair.KeyPair
import io.github.kotlinmania.rcgen.keypair.SigningKey
import io.github.kotlinmania.rcgen.signalgo.PKCS_ECDSA_P256_SHA256
import io.github.kotlinmania.rcgen.signalgo.SignatureAlgorithm
import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.string.RustAllocString
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.alloc.vec.new
import io.github.kotlinmania.rustlang.core.clone.clone
import io.github.kotlinmania.rustlang.core.mem.NativeHandleTypeLayout
import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.mem.TransparentTypeLayout
import io.github.kotlinmania.rustlang.core.mem.TypeLayout
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.time.Duration
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.CertificateRevocationListDer
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.webpki.BorrowedCertRevocationList
import io.github.kotlinmania.webpki.CertRevocationList
import io.github.kotlinmania.webpki.EndEntityCert
import io.github.kotlinmania.webpki.Error
import io.github.kotlinmania.webpki.ExpirationPolicy
import io.github.kotlinmania.webpki.KeyUsage
import io.github.kotlinmania.webpki.OwnedCertRevocationList
import io.github.kotlinmania.webpki.RevocationCheckDepth
import io.github.kotlinmania.webpki.RevocationOptions
import io.github.kotlinmania.webpki.RevocationOptionsBuilder
import io.github.kotlinmania.webpki.UnknownStatusPolicy
import io.github.kotlinmania.webpki.anchorFromTrustedCert
import io.github.kotlinmania.webpki.ring.ECDSA_P256_SHA256
import io.github.kotlinmania.x509parser.oidRegistry
import io.github.kotlinmania.x509parser.oidregistry.OID_X509_COMMON_NAME
import io.github.kotlinmania.x509parser.oidregistry.OID_X509_EXT_CRL_DISTRIBUTION_POINTS

public val ALGS: List<SignatureVerificationAlgorithm> = listOf(ECDSA_P256_SHA256, io.github.kotlinmania.webpki.awslcrs.ECDSA_P256_SHA256)

internal fun checkCert(ee: List<UByte>, intermediates: List<List<UByte>>, ca: List<UByte>, revocation: RevocationOptions?): Result<Unit, Error> {
    val ca1 = CertificateDer.from(ca)
    val anchors = listOf(anchorFromTrustedCert(ca1).unwrap())
    val ee1 = CertificateDer.from(ee)
    val cert = EndEntityCert.tryFrom(ee1).unwrap()
    val time = UnixTime.sinceUnixEpoch(Duration.fromSecs(0x1fedf00duL))
    val intermediates1 = Vec.from(intermediates.map({ cert1 -> CertificateDer.from(cert1) }).toList())
    return cert.verifyForUsage(ALGS, anchors, intermediates1, time, KeyUsage.clientAuth(), revocation, null).map({ Unit })
}

public open class CertChain internal constructor(
    rootCtorArg: CertifiedIssuer<KeyPair>,
    public var intB: Intermediate,
    public var intA: Intermediate,
    public var eeCert: Certificate,
    public var eeSerial: SerialNumber,
    public var eeCertTopbit: Certificate,
    public var eeTopbitSerial: SerialNumber,
) {
    public var root: CertifiedIssuer<KeyPair> = rootCtorArg
        internal set

    public open fun intermediates(): List<List<UByte>> = listOf(this.intA.issuer.der().asRef(), this.intB.issuer.der().asRef())

    public open fun generateEeWithCustomCrlDps(customDpDer: Vec<UByte, Global>): Pair<Certificate, SerialNumber> {
        val eeParams = CertificateParams.new(Vec.from(listOf(RustAllocString.from("test.example.com")), RustAllocString.TYPE_LAYOUT)).unwrap()
        eeParams.distinguishedName.push(DnType.CommonName, "test.example.com")
        val serial = SerialNumber.from(0xDEADBEEFuL)
        eeParams.serialNumber = serial.clone()
        eeParams.customExtensions.push(CustomExtension.fromOidContent(Vec.from(OID_X509_EXT_CRL_DISTRIBUTION_POINTS.iter().unwrap().toList()), customDpDer.asSlice()))
        val cert = eeParams.signedBy(KeyPair.generateFor(RCGEN_SIGNATURE_ALG).unwrap(), this.intA.issuer).unwrap()
        return Pair(cert, serial)
    }

    public companion object {
        public operator fun invoke(
            root: CertifiedIssuer<KeyPair>,
            intB: Intermediate,
            intA: Intermediate,
            eeCert: Certificate,
            eeSerial: SerialNumber,
            eeCertTopbit: Certificate,
            eeTopbitSerial: SerialNumber,
        ): CertChain = CertChain(
            rootCtorArg = root,
            intB = intB,
            intA = intA,
            eeCert = eeCert,
            eeSerial = eeSerial,
            eeCertTopbit = eeCertTopbit,
            eeTopbitSerial = eeTopbitSerial,
        )

        public fun noKeyUsages(chainName: String): CertChain = CertChain.generate(chainName, Vec.new(), Vec.new())

        public fun noCrlKeyUsage(chainName: String): CertChain = CertChain.generate(chainName, Vec.from(listOf(KeyUsagePurpose.DigitalSignature, KeyUsagePurpose.KeyCertSign), NativeHandleTypeLayout<KeyUsagePurpose>()), Vec.new())

        public fun withCrlKeyUsage(chainName: String): CertChain = CertChain.generate(chainName, Vec.from(listOf(KeyUsagePurpose.DigitalSignature, KeyUsagePurpose.KeyCertSign, KeyUsagePurpose.CrlSign), NativeHandleTypeLayout<KeyUsagePurpose>()), Vec.new())

        public fun withCrlDps(chainName: String, crlDpUris: Vec<RustAllocString, Global>): CertChain = CertChain.generate(chainName, Vec.new(), Vec.from(listOf(CrlDistributionPoint(uris = crlDpUris)), NativeHandleTypeLayout<CrlDistributionPoint>()))

        public fun withCertDps(chainName: String, crlDps: Vec<CrlDistributionPoint, Global>): CertChain = CertChain.generate(chainName, Vec.new(), crlDps)

        public fun generate(chainName: String, keyUsage: Vec<KeyUsagePurpose, Global>, crlDps: Vec<CrlDistributionPoint, Global>): CertChain {
            val rootKey = KeyPair.generateFor(RCGEN_SIGNATURE_ALG).unwrap()
            val rootParams = CertificateParams.new(Vec.from(listOf(RustAllocString.from("ca.$chainName")), RustAllocString.TYPE_LAYOUT)).unwrap()
            rootParams.distinguishedName.push(DnType.OrganizationName, chainName)
            rootParams.distinguishedName.push(DnType.CommonName, "issuer.example.com")
            rootParams.isCa = IsCa.Ca(BasicConstraints.Unconstrained)
            rootParams.keyUsages = keyUsage.clone()
            rootParams.crlDistributionPoints = crlDps.clone()
            val root = CertifiedIssuer.selfSigned(rootParams, rootKey).unwrap()
            val intB =
                Intermediate.generate((RustAllocString.from("int.b.$chainName")).asStr(), listOf(
                    0x21u.toUByte(),
                    0x22u.toUByte(),
                    0x23u.toUByte(),
                    0x24u.toUByte(),
                    0x25u.toUByte(),
                    0x26u.toUByte(),
                    0x27u.toUByte(),
                    0x28u.toUByte(),
                    0x29u.toUByte(),
                    0x2Au.toUByte(),
                    0x2Bu.toUByte(),
                    0x2Cu.toUByte(),
                    0x2Du.toUByte(),
                    0x2Eu.toUByte(),
                    0x2Fu.toUByte(),
                    0x30u.toUByte(),
                    0x31u.toUByte(),
                    0x32u.toUByte(),
                    0x33u.toUByte(),
                    0x34u.toUByte(),
                ), keyUsage.clone(), crlDps.clone(), root)
            val intA =
                Intermediate.generate((RustAllocString.from("int.a.$chainName")).asStr(), listOf(
                    0x11u.toUByte(),
                    0x12u.toUByte(),
                    0x13u.toUByte(),
                    0x14u.toUByte(),
                    0x15u.toUByte(),
                    0x16u.toUByte(),
                    0x17u.toUByte(),
                    0x18u.toUByte(),
                    0x19u.toUByte(),
                    0x1Au.toUByte(),
                    0x1Bu.toUByte(),
                    0x1Cu.toUByte(),
                    0x1Du.toUByte(),
                    0x1Eu.toUByte(),
                    0x1Fu.toUByte(),
                    0x20u.toUByte(),
                    0x21u.toUByte(),
                    0x22u.toUByte(),
                    0x23u.toUByte(),
                    0x24u.toUByte(),
                ), keyUsage, crlDps.clone(), intB.issuer)
            val eeParams = CertificateParams.new(Vec.from(listOf(RustAllocString.from("test.example.com")), RustAllocString.TYPE_LAYOUT)).unwrap()
            eeParams.distinguishedName.push(DnType.OrganizationName, chainName)
            eeParams.distinguishedName.push(DnType.CommonName, "test.example.com")
            val eeSerial =
                SerialNumber.fromSlice(listOf(
                    0x01u.toUByte(),
                    0x02u.toUByte(),
                    0x03u.toUByte(),
                    0x04u.toUByte(),
                    0x05u.toUByte(),
                    0x06u.toUByte(),
                    0x07u.toUByte(),
                    0x08u.toUByte(),
                    0x09u.toUByte(),
                    0x0Au.toUByte(),
                    0x0Bu.toUByte(),
                    0x0Cu.toUByte(),
                    0x0Du.toUByte(),
                    0x0Eu.toUByte(),
                    0x0Fu.toUByte(),
                    0x10u.toUByte(),
                    0x11u.toUByte(),
                    0x12u.toUByte(),
                    0x13u.toUByte(),
                    0x14u.toUByte(),
                ))
            eeParams.serialNumber = eeSerial.clone()
            eeParams.crlDistributionPoints = crlDps
            val eeCert = eeParams.signedBy(KeyPair.generateFor(RCGEN_SIGNATURE_ALG).unwrap(), intA.issuer).unwrap()
            val eeParamsTopbit = eeParams.clone()
            val eeTopbitSerial = SerialNumber.fromSlice(listOf(0x80u.toUByte(), 0xDEu.toUByte(), 0xADu.toUByte(), 0xBEu.toUByte(), 0xEFu.toUByte(), 0xF0u.toUByte(), 0x0Du.toUByte()))
            eeParamsTopbit.serialNumber = eeTopbitSerial.clone()
            val eeCertTopbit = eeParamsTopbit.signedBy(KeyPair.generateFor(RCGEN_SIGNATURE_ALG).unwrap(), intA.issuer).unwrap()
            return CertChain(root = root, intB = intB, intA = intA, eeCert = eeCert, eeSerial = eeSerial, eeCertTopbit = eeCertTopbit, eeTopbitSerial = eeTopbitSerial)
        }
    }
}

public open class Intermediate internal constructor(
    public var params: CertificateParams,
    public var serial: SerialNumber,
    issuerCtorArg: CertifiedIssuer<KeyPair>,
) {
    public var issuer: CertifiedIssuer<KeyPair> = issuerCtorArg
        internal set

    public open fun generateCrlBadSig(serial: SerialNumber): CertificateRevocationListDer {
        val badKey = KeyPair.generateFor(RCGEN_SIGNATURE_ALG).unwrap()
        val paramsWithCrlSign = this.params.clone()
        if (!paramsWithCrlSign.keyUsages.contains(KeyUsagePurpose.CrlSign)) {
            paramsWithCrlSign.keyUsages.push(KeyUsagePurpose.CrlSign)
        }
        val issuer = CertifiedIssuer.selfSigned(paramsWithCrlSign, badKey).unwrap()
        return crlParams(serial, null, null).signedBy(issuer).unwrap().into()
    }

    public open fun generateCrl(serial: SerialNumber, issuingDp: CrlIssuingDistributionPoint?, notAfterSecs: ULong?): CertificateRevocationListDer = crlParams(serial, issuingDp, notAfterSecs).signedBy(this.issuer).unwrap().into()

    public open fun generateCrlWithCrlSign(serial: SerialNumber): CertificateRevocationListDer {
        val signer = this.crlSigner()
        return crlParams(serial, null, null).signedBy(signer).unwrap().into()
    }

    public open fun crlSigner(): Issuer<KeyPair> {
        val params = this.params.clone()
        if (!params.keyUsages.contains(KeyUsagePurpose.CrlSign)) {
            params.keyUsages.push(KeyUsagePurpose.CrlSign)
        }
        return Issuer.new(params, this.issuer.key())
    }

    public companion object {
        public operator fun invoke(
            params: CertificateParams,
            serial: SerialNumber,
            issuer: CertifiedIssuer<KeyPair>,
        ): Intermediate = Intermediate(
            params = params,
            serial = serial,
            issuerCtorArg = issuer,
        )

        public fun generate(name: String, serialBytes: List<UByte>, keyUsage: Vec<KeyUsagePurpose, Global>, crlDps: Vec<CrlDistributionPoint, Global>, parent: CertifiedIssuer<SigningKey>): Intermediate {
            var params = CertificateParams.new(Vec.from(listOf(RustAllocString.from(name)), RustAllocString.TYPE_LAYOUT)).unwrap()
            params.distinguishedName.push(DnType.OrganizationName, name)
            params.distinguishedName.push(DnType.CommonName, "issuer.example.com")
            params.isCa = IsCa.Ca(BasicConstraints.Unconstrained)
            params.keyUsages = keyUsage
            val serial = SerialNumber.fromSlice(serialBytes)
            params.serialNumber = serial.clone()
            params.crlDistributionPoints = crlDps
            val key = KeyPair.generateFor(RCGEN_SIGNATURE_ALG).unwrap()
            val issuer = CertifiedIssuer.signedBy(params.clone(), key, parent).unwrap()
            return Intermediate(params = params, serial = serial, issuer = issuer)
        }
    }
}

internal fun crlParams(serialNumber: SerialNumber, issuingDistributionPoint: CrlIssuingDistributionPoint?, notAfterSecs: ULong?): CertificateRevocationListParams = CertificateRevocationListParams(thisUpdate = dateTimeYmd(1970, 1u.toUByte(), 1u.toUByte()) + Duration.fromSecs(NOT_BEFORE_SECS), nextUpdate = dateTimeYmd(1970, 1u.toUByte(), 1u.toUByte()) + Duration.fromSecs((notAfterSecs ?: NOT_AFTER_SECS)), crlNumber = SerialNumber.from(1234), issuingDistributionPoint = issuingDistributionPoint, keyIdentifierMethod = KeyIdMethod.Sha256, revokedCerts = Vec.from(listOf(RevokedCertParams(serialNumber = serialNumber, revocationTime = dateTimeYmd(2024, 1u.toUByte(), 1u.toUByte()), reasonCode = RevocationReason.KeyCompromise, invalidityDate = null)), NativeHandleTypeLayout<RevokedCertParams>()))

/**
 * Helper to run a revocation check with a custom EE cert and CRL IDP.
 */
internal fun checkCustomEeRevoked(chain: CertChain, eeCert: Certificate, eeSerial: SerialNumber, idp: CrlIssuingDistributionPoint): Result<Unit, Error> {
    val eeCrl = chain.intA.generateCrl(eeSerial, idp, null)
    val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeCrl).unwrap()))
    val revocation =
        RevocationOptionsBuilder
            .new(crls)
            .unwrap()
            .withDepth(RevocationCheckDepth.EndEntity)
            .build()
    return checkCert(eeCert.der(), chain.intermediates(), chain.root.der(), revocation)
}

/**
 * Build a DistributionPoint with a fullName containing a single URI general name.
 */
internal fun buildUriDp(uri: String): Vec<UByte, Global> {
    // uniformResourceIdentifier [6] IMPLICIT IA5String
    val uriName = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.ContextPrimitive6, uri.encodeToByteArray().map { it.toUByte() }, uriName)
    // fullName [0] IMPLICIT GeneralNames
    val fullName = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.ContextConstructed0, uriName.asSlice(), fullName)
    // distributionPoint [0] CONSTRUCTED
    val distPoint = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.ContextConstructed0, fullName.asSlice(), distPoint)
    val result = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.Sequence, distPoint.asSlice(), result)
    return result
}

/**
 * Build a DistributionPoint with a fullName URI and a reasons bit flag.
 */
internal fun buildReasonsDp(uri: String): Vec<UByte, Global> {
    val uriName = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.ContextPrimitive6, uri.encodeToByteArray().map { it.toUByte() }, uriName)
    val fullName = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.ContextConstructed0, uriName.asSlice(), fullName)
    val dpContent = Vec.new<UByte>(PrimitiveLayouts.U8)
    // distributionPoint [0] CONSTRUCTED
    writeDerTlv(Tag.ContextConstructed0, fullName.asSlice(), dpContent)
    // reasons [1] IMPLICIT BIT STRING: keyCompromise (bit 1)
    // BIT STRING content: unusedBits=6, value=0x40
    writeDerTlv(Tag.ContextPrimitive1, listOf(0x06u.toUByte(), 0x40u.toUByte()), dpContent)
    val result = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.Sequence, dpContent.asSlice(), result)
    return result
}

/**
 * Build a DistributionPoint with only a cRLIssuer (indirect CRL, no distributionPoint name).
 */
internal fun buildIndirectDp(): Vec<UByte, Global> {
    // directoryName [4] CONSTRUCTED ( Name )
    val attr = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.ObjectId, OID_X509_COMMON_NAME.encodeToByteArray().map { it.toUByte() }, attr)
    // OID 2.5.4.3 (commonName)
    writeDerTlv(Tag.Utf8String, "indirect.example.com".encodeToByteArray().map { it.toUByte() }, attr)
    // UTF8String
    val attrSeq = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.Sequence, attr.asSlice(), attrSeq)
    // SEQUENCE (AttributeTypeAndValue)
    val attrSet = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.Set, attrSeq.asSlice(), attrSet)
    // SET
    val name = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.Sequence, attrSet.asSlice(), name)
    // SEQUENCE (Name)
    val dirName = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.ContextConstructed4, name.asSlice(), dirName)
    // directoryName [4] CONSTRUCTED
    // cRLIssuer [2] IMPLICIT GeneralNames (replaces SEQUENCE tag)
    val crlIssuer = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.ContextConstructed2, dirName.asSlice(), crlIssuer)
    val result = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.Sequence, crlIssuer.asSlice(), result)
    return result
}

/**
 * Build a DistributionPoint with nameRelativeToCRLIssuer (no fullName).
 */
internal fun buildRelativeNameDp(): Vec<UByte, Global> {
    val attr = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.ObjectId, OID_X509_COMMON_NAME.encodeToByteArray().map { it.toUByte() }, attr)
    writeDerTlv(Tag.Utf8String, "example.com".encodeToByteArray().map { it.toUByte() }, attr)
    val attrSeq = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.Sequence, attr.asSlice(), attrSeq)
    // nameRelativeToCRLIssuer [1] IMPLICIT SET (replaces SET tag 0x31 with 0xA1)
    val relativeName = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.ContextConstructed1, attrSeq.asSlice(), relativeName)
    // distributionPoint [0] CONSTRUCTED
    val distPoint = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.ContextConstructed0, relativeName.asSlice(), distPoint)
    val result = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.Sequence, distPoint.asSlice(), result)
    return result
}

/**
 * Build a CRLDistributionPoints extension value (SEQUENCE OF DistributionPoint).
 */
internal fun buildCrlDpsExtension(dps: List<Vec<UByte, Global>>): Vec<UByte, Global> {
    val content = Vec.new<UByte>(PrimitiveLayouts.U8)
    for (dp in dps) {
        content.extendFromSlice(dp.asSlice())
    }
    val result = Vec.new<UByte>(PrimitiveLayouts.U8)
    writeDerTlv(Tag.Sequence, content.asSlice(), result)
    return result
}

internal fun matchingIdp(): CrlIssuingDistributionPoint = CrlIssuingDistributionPoint(distributionPoint = CrlDistributionPoint(uris = Vec.from(listOf(RustAllocString.from(MATCHING_URI)), RustAllocString.TYPE_LAYOUT)), scope = null)

/**
 * Encode a DER tag-length-value triple into `buf`.
 */
internal fun writeDerTlv(tag: Tag, value: List<UByte>, buf: Vec<UByte, Global>) {
    buf.push(tag.toUByte())
    val len = value.size
    if (len < 0x80) {
        buf.push(len.toUByte())
    } else if (len < 0x100) {
        buf.push(0x81)
        buf.push(len.toUByte())
    } else {
        buf.push(0x82)
        buf.push((len shr 8).toUByte())
        buf.push(len.toUByte())
    }
    buf.extendFromSlice(value)
}

public sealed class Tag(
    public val value: UByte,
) {
    public data object ObjectId : Tag(0x06u.toUByte())
    public data object Utf8String : Tag(0x0cu.toUByte())
    public data object Sequence : Tag(0x30u.toUByte())
    public data object Set : Tag(0x31u.toUByte())
    public data object ContextPrimitive1 : Tag((0x80u.toUByte() or 1u.toUByte()).toUByte())
    public data object ContextPrimitive6 : Tag((0x80u.toUByte() or 6u.toUByte()).toUByte())
    public data object ContextConstructed0 : Tag((0x80u.toUByte() or 0x20u.toUByte()).toUByte())
    public data object ContextConstructed1 : Tag((0x80u.toUByte() or 0x20u.toUByte() or 1u.toUByte()).toUByte())
    public data object ContextConstructed2 : Tag((0x80u.toUByte() or 0x20u.toUByte() or 2u.toUByte()).toUByte())
    public data object ContextConstructed4 : Tag((0x80u.toUByte() or 0x20u.toUByte() or 4u.toUByte()).toUByte())

    public fun toByte(): Byte = value.toByte()

    public fun toUByte(): UByte = value

    public fun toShort(): Short = value.toShort()

    public fun toUShort(): UShort = value.toUShort()

    public fun toInt(): Int = value.toInt()

    public fun toUInt(): UInt = value.toUInt()

    public fun toLong(): Long = value.toLong()

    public fun toULong(): ULong = value.toULong()

    public companion object {
        public fun typeLayout(): TypeLayout<Tag> =
            TransparentTypeLayout<Tag, UByte>(PrimitiveLayouts.U8, { discriminant ->
                when (discriminant) {
                    Tag.ObjectId.value -> Tag.ObjectId
                    Tag.Utf8String.value -> Tag.Utf8String
                    Tag.Sequence.value -> Tag.Sequence
                    Tag.Set.value -> Tag.Set
                    Tag.ContextPrimitive1.value -> Tag.ContextPrimitive1
                    Tag.ContextPrimitive6.value -> Tag.ContextPrimitive6
                    Tag.ContextConstructed0.value -> Tag.ContextConstructed0
                    Tag.ContextConstructed1.value -> Tag.ContextConstructed1
                    Tag.ContextConstructed2.value -> Tag.ContextConstructed2
                    Tag.ContextConstructed4.value -> Tag.ContextConstructed4
                    else -> throw IllegalArgumentException("Invalid Tag discriminant: " + discriminant)
                }
            }, { it.value })
    }
}

public val RCGEN_SIGNATURE_ALG: SignatureAlgorithm = PKCS_ECDSA_P256_SHA256

public val NOT_BEFORE_SECS: ULong = 0x1FEDF00DuL - 30uL

public val NOT_AFTER_SECS: ULong = 0x1FEDF00DuL + 30uL

// CRL Distribution Point URIs for certificates (must have at least one URI matching VALID_CRL_DP_URIS)
public val VALID_CERT_CRL_DP_URIS: List<String> = listOf("http://example.com/another.crl", "http://example.com/valid.crl")

// CRL Issuing Distribution Point URIs (must have at least one URI matching VALID_CERT_CRL_DP_URIS)
public val VALID_CRL_DP_URIS: List<String> = listOf("http://example.com/yet.another.crl", "http://example.com/valid.crl")

public val MATCHING_URI: String = "http://example.com/valid.crl"

public val NON_MATCHING_URI: String = "http://example.com/other.crl"

public class RevocationTests {
    @kotlin.test.Test
    public fun noCrlsTest() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), null)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun noRelevantCrlEeDepthAllowUnknown() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val otherChain = CertChain.noKeyUsages("other_chain")
        val noMatchCrl = otherChain.intA.generateCrl(chain.eeSerial.clone(), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(noMatchCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun noRelevantCrlEeDepthForbidUnknown() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val otherChain = CertChain.noKeyUsages("other_chain")
        val noMatchCrl = otherChain.intA.generateCrl(chain.eeSerial.clone(), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(noMatchCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.UnknownRevocationStatus)))
    }

    @kotlin.test.Test
    public fun eeNotRevokedEeDepth() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val eeNotRevokedCrl = chain.intA.generateCrl(SerialNumber.from(12345), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeNotRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun eeNotRevokedChainDepth() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val eeNotRevokedCrl = chain.intA.generateCrl(SerialNumber.from(12345), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeNotRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun eeRevokedBadsigEeDepth() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val eeRevokedBadsig = chain.intA.generateCrlBadSig(chain.eeSerial.clone())
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeRevokedBadsig).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.InvalidCrlSignatureForPublicKey)))
    }

    @kotlin.test.Test
    public fun eeRevokedWrongKuEeDepth() {
        val chain = CertChain.noCrlKeyUsage("no_crl_ku_chain")
        val eeRevokedCrl = chain.intA.generateCrlWithCrlSign(chain.eeSerial.clone())
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.IssuerNotCrlSigner)))
    }

    @kotlin.test.Test
    public fun eeNotRevokedWrongKuEeDepth() {
        val chain = CertChain.noCrlKeyUsage("no_crl_ku_chain")
        val eeNotRevokedCrl = chain.intA.generateCrlWithCrlSign(SerialNumber.from(12345))
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeNotRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.IssuerNotCrlSigner)))
    }

    @kotlin.test.Test
    public fun eeRevokedNoKuEeDepth() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val eeRevokedCrl = chain.intA.generateCrl(chain.eeSerial.clone(), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    @kotlin.test.Test
    public fun eeRevokedCrlKuEeDepth() {
        val chain = CertChain.withCrlKeyUsage("ku_chain")
        val eeRevokedCrl = chain.intA.generateCrl(chain.eeSerial.clone(), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    @kotlin.test.Test
    public fun noCrlsTestChainDepth() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), null)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun noRelevantCrlChainDepthAllowUnknown() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val otherChain = CertChain.noKeyUsages("other_chain")
        val noMatchCrl = otherChain.intB.generateCrl(chain.intA.serial.clone(), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(noMatchCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun noRelevantCrlChainDepthForbidUnknown() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val otherChain = CertChain.noKeyUsages("other_chain")
        val noMatchCrl = otherChain.intB.generateCrl(chain.intA.serial.clone(), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(noMatchCrl).unwrap()))
        val revocation = RevocationOptionsBuilder.new(crls).unwrap().build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.UnknownRevocationStatus)))
    }

    @kotlin.test.Test
    public fun intNotRevokedChainDepth() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val intNotRevokedCrl = chain.intB.generateCrl(SerialNumber.from(12345), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(intNotRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun intNotRevokedChainDepthForbidUnknown() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val intNotRevokedCrl = chain.intB.generateCrl(SerialNumber.from(12345), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(intNotRevokedCrl).unwrap()))
        val revocation = RevocationOptionsBuilder.new(crls).unwrap().build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.UnknownRevocationStatus)))
    }

    @kotlin.test.Test
    public fun intRevokedBadsigChainDepth() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val intRevokedBadsig = chain.intB.generateCrlBadSig(chain.intA.serial.clone())
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(intRevokedBadsig).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.InvalidCrlSignatureForPublicKey)))
    }

    @kotlin.test.Test
    public fun intRevokedWrongKuChainDepth() {
        val chain = CertChain.noCrlKeyUsage("no_crl_ku_chain")
        val intRevokedCrl = chain.intB.generateCrlWithCrlSign(chain.intA.serial.clone())
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(intRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.IssuerNotCrlSigner)))
    }

    @kotlin.test.Test
    public fun eeRevokedChainDepth() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val eeRevokedCrl = chain.intA.generateCrl(chain.eeSerial.clone(), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    @kotlin.test.Test
    public fun eeRevokedChainDepthOwned() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val eeRevokedCrl = chain.intA.generateCrl(chain.eeSerial.clone(), null, null)
        val crls = listOf(CertRevocationList.Owned(OwnedCertRevocationList.fromDer(eeRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    @kotlin.test.Test
    public fun intRevokedNoKuChainDepth() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val intRevokedCrl = chain.intB.generateCrl(chain.intA.serial.clone(), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(intRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    @kotlin.test.Test
    public fun intRevokedCrlKuChainDepth() {
        val chain = CertChain.withCrlKeyUsage("ku_chain")
        val intRevokedCrl = chain.intB.generateCrl(chain.intA.serial.clone(), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(intRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    @kotlin.test.Test
    public fun eeRevokedTopbitSerial() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val eeRevokedCrl = chain.intA.generateCrl(chain.eeTopbitSerial.clone(), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCertTopbit.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    // Chain with no CRL distribution points in certs, but CRL has an IDP.
    // CRL should still be considered relevant because certs have no DP.
    @kotlin.test.Test
    public fun eeNoDpCrlIdp() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val eeCrl = chain.intA.generateCrl(SerialNumber.from(0xFFFF), CrlIssuingDistributionPoint(distributionPoint = CrlDistributionPoint(uris = VALID_CRL_DP_URIS.map({ s -> RustAllocString.from(s) }).collect()), scope = null), null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    // Chain with CRL distribution points in certs, CRL has no IDP.
    // CRL should be considered relevant because CRL without IDP covers "everything".
    @kotlin.test.Test
    public fun eeNotRevokedCrlNoIdp() {
        val chain = CertChain.withCrlDps("dp_chain", VALID_CERT_CRL_DP_URIS.map({ s -> RustAllocString.from(s) }).collect())
        val eeCrl = chain.intA.generateCrl(SerialNumber.from(0xFFFF), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    // Chain with CRL distribution points in certs, CRL has no IDP.
    // EE is revoked, so should return CertRevoked.
    @kotlin.test.Test
    public fun eeRevokedCrlNoIdp() {
        val chain = CertChain.withCrlDps("dp_chain", VALID_CERT_CRL_DP_URIS.map({ s -> RustAllocString.from(s) }).collect())
        val eeCrl = chain.intA.generateCrl(chain.eeSerial.clone(), null, null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    // Chain with CRL distribution points in certs, CRL has non-matching IDP.
    // CRL should not be considered relevant, so UnknownRevocationStatus.
    @kotlin.test.Test
    public fun eeCrlMismatchedIdpUnknownStatus() {
        val chain = CertChain.withCrlDps("dp_chain", VALID_CERT_CRL_DP_URIS.map({ s -> RustAllocString.from(s) }).collect())
        val eeCrl = chain.intA.generateCrl(SerialNumber.from(0xFFFF), CrlIssuingDistributionPoint(distributionPoint = CrlDistributionPoint(uris = Vec.from(listOf(RustAllocString.from("http://does.not.match.example.com")), RustAllocString.TYPE_LAYOUT)), scope = null), null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.UnknownRevocationStatus)))
    }

    // Chain with CRL distribution points in certs, CRL has matching IDP.
    // CRL should be considered relevant, EE is not revoked, so OK.
    @kotlin.test.Test
    public fun eeDpIdpMatch() {
        val dpUris = Vec.from(listOf(RustAllocString.from("http://example.com/valid.crl")), RustAllocString.TYPE_LAYOUT)
        val chain = CertChain.withCrlDps("dp_chain", dpUris.clone())
        val eeCrl = chain.intA.generateCrl(SerialNumber.from(0xFFFF), CrlIssuingDistributionPoint(distributionPoint = CrlDistributionPoint(uris = dpUris), scope = null), null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    // Use an expired CRL but don't enforce expiration policy (default is to ignore).
    // Should be OK because we don't enforce expiration.
    @kotlin.test.Test
    public fun expiredCrlIgnoreExpiration() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        val expiredNextUpdate = 0x1FEDF00D - 1
        val eeCrl = chain.intA.generateCrl(SerialNumber.from(0xFFFF), null, expiredNextUpdate)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Ok<Unit, Error>(Unit)))
    }

    @kotlin.test.Test
    public fun eeRevokedExpiredCrl() {
        val chain = CertChain.noKeyUsages("no_ku_chain")
        // Use a nextUpdate that's after thisUpdate but before verification time
        // to create an expired CRL. Verification time is 0x1FedF00d.
        val expiredNextUpdate = 0x1FEDF00D - 1
        val eeRevokedCrl = chain.intA.generateCrl(chain.eeSerial.clone(), null, expiredNextUpdate)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeRevokedCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .withExpirationPolicy(ExpirationPolicy.Enforce)
                .build()
        check(run {
            val matchVal = checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)
            when {
                matchVal is Result.Err && matchVal.errValue() is Error.CrlExpired -> true
                else -> false
            }
        })
    }

    // Cert has two normal DPs; first doesn't match IDP, second does.
    // Proves the outer certDp loop continues to the next DP when URIs don't match.
    @kotlin.test.Test
    public fun eeRevokedMultiDpSecondMatches() {
        val chain = CertChain.withCertDps("multi_dp_chain", Vec.from(listOf(CrlDistributionPoint(uris = Vec.from(listOf(RustAllocString.from(NON_MATCHING_URI)), RustAllocString.TYPE_LAYOUT)), CrlDistributionPoint(uris = Vec.from(listOf(RustAllocString.from(MATCHING_URI)), RustAllocString.TYPE_LAYOUT))), NativeHandleTypeLayout<CrlDistributionPoint>()))
        check((checkCustomEeRevoked(chain, chain.eeCert, chain.eeSerial.clone(), matchingIdp())).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    // First DP has reasons (should be skipped), second is a valid match.
    // Proves that a reason-partitioned DP is skipped via continue, not return false.
    @kotlin.test.Test
    public fun eeRevokedReasonsDpThenValidDp() {
        val chain = CertChain.noKeyUsages("reasons_then_valid")
        val dpDer = buildCrlDpsExtension(listOf(buildReasonsDp(NON_MATCHING_URI), buildUriDp(MATCHING_URI)))
        val (eeCert, eeSerial) = chain.generateEeWithCustomCrlDps(dpDer)
        check((checkCustomEeRevoked(chain, eeCert, eeSerial, matchingIdp())).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    // First DP is indirect (cRLIssuer, should be skipped), second is a valid match.
    // Proves that an indirect CRL DP is skipped via continue, not return false.
    @kotlin.test.Test
    public fun eeRevokedIndirectDpThenValidDp() {
        val chain = CertChain.noKeyUsages("indirect_then_valid")
        val dpDer = buildCrlDpsExtension(listOf(buildIndirectDp(), buildUriDp(MATCHING_URI)))
        val (eeCert, eeSerial) = chain.generateEeWithCustomCrlDps(dpDer)
        check((checkCustomEeRevoked(chain, eeCert, eeSerial, matchingIdp())).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    // First DP has a relative name (no fullName, should be skipped), second is a valid match.
    // Proves that a DP without fullName is skipped via continue, not return false.
    @kotlin.test.Test
    public fun eeRevokedNofullnameDpThenValidDp() {
        val chain = CertChain.noKeyUsages("nofullname_then_valid")
        val dpDer = buildCrlDpsExtension(listOf(buildRelativeNameDp(), buildUriDp(MATCHING_URI)))
        val (eeCert, eeSerial) = chain.generateEeWithCustomCrlDps(dpDer)
        check((checkCustomEeRevoked(chain, eeCert, eeSerial, matchingIdp())).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }

    // A revoked EE cert must be rejected when the matching DP/IDP URI is not
    // the first URI in either sequence. Exercises the iterator exhaustion bug
    // in uriNameInCommon(): after checking the first IDP URI against all DP
    // URIs, the DP iterator is exhausted and later IDP URIs are never compared
    // against the DP names, causing the CRL to be treated as non-authoritative.
    @kotlin.test.Test
    public fun eeRevokedDpIdpMatchLaterUri() {
        val certDpUris = Vec.from(listOf(RustAllocString.from("http://example.com/other.crl"), RustAllocString.from("http://example.com/valid.crl")), RustAllocString.TYPE_LAYOUT)
        val chain = CertChain.withCrlDps("dp_later_uri_chain", certDpUris)
        val crlIdpUris = Vec.from(listOf(RustAllocString.from("http://example.com/another.crl"), RustAllocString.from("http://example.com/valid.crl")), RustAllocString.TYPE_LAYOUT)
        val eeCrl = chain.intA.generateCrl(chain.eeSerial.clone(), CrlIssuingDistributionPoint(distributionPoint = CrlDistributionPoint(uris = crlIdpUris), scope = null), null)
        val crls = listOf(CertRevocationList.Borrowed(BorrowedCertRevocationList.fromDer(eeCrl).unwrap()))
        val revocation =
            RevocationOptionsBuilder
                .new(crls)
                .unwrap()
                .withDepth(RevocationCheckDepth.EndEntity)
                .withStatusPolicy(UnknownStatusPolicy.Allow)
                .build()
        check((checkCert(chain.eeCert.der(), chain.intermediates(), chain.root.der(), revocation)).rustEquals(Result.Err<Unit, Error>(Error.CertRevoked)))
    }
}
