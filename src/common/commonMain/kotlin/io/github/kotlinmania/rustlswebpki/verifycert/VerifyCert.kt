// port-lint: source verify_cert.rs
package io.github.kotlinmania.rustlswebpki.verifycert

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.alloc.vec.new
import io.github.kotlinmania.rustlang.core.convert.AsRef
import io.github.kotlinmania.rustlang.core.convert.num.from
import io.github.kotlinmania.rustlang.core.fmt.builders.debugStructNew
import io.github.kotlinmania.rustlang.core.mem.FieldSpec
import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.mem.ReprKind
import io.github.kotlinmania.rustlang.core.mem.StructLayout
import io.github.kotlinmania.rustlang.core.mem.StructTypeLayout
import io.github.kotlinmania.rustlang.core.mem.get
import io.github.kotlinmania.rustlang.core.num.checkedSub
import io.github.kotlinmania.rustlang.core.ops.controlflow.ControlFlow
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.splitFirst
import io.github.kotlinmania.rustlang.core.slice.splitLast
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import io.github.kotlinmania.rustlspkitypes.SubjectPublicKeyInfoDer
import io.github.kotlinmania.rustlspkitypes.TrustAnchor
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.rustlswebpki.cert.Cert
import io.github.kotlinmania.rustlswebpki.crl.RevocationOptions
import io.github.kotlinmania.rustlswebpki.der.Tag
import io.github.kotlinmania.rustlswebpki.der.expectTag
import io.github.kotlinmania.rustlswebpki.endentity.EndEntityCert
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.error.fromControlFlowErrorError
import io.github.kotlinmania.rustlswebpki.publicValuesEq
import io.github.kotlinmania.rustlswebpki.signeddata.verifySignedData
import io.github.kotlinmania.rustlswebpki.subjectname.checkNameConstraints
import io.github.kotlinmania.rustlswebpki.trustanchor.spkiForAnchor
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader
import io.github.kotlinmania.untrusted.readAllOptional
import kotlin.io.encoding.Base64

// Use `a` for scopes that we don't care about, `p` for scopes that become a part of
// the `VerifiedPath`.
public open class ChainOptions<V>(
    public var eku: V,
    public var supportedSigAlgs: List<SignatureVerificationAlgorithm>,
    public var trustAnchors: List<TrustAnchor>,
    public var intermediateCerts: List<CertificateDer>,
    public var revocation: RevocationOptions?,
    public var distrustedSpkis: List<List<UByte>>,
) {
    public companion object
}

public fun <V : ExtendedKeyUsageValidator> ChainOptions<V>.buildChain(endEntity: EndEntityCert, time: UnixTime, verifyPath: (VerifiedPath) -> Result<Unit, Error>?): Result<VerifiedPath, Error> {
    val path = PartialPath.new(endEntity)
    return run {
        val matchVal = this.buildChainInner(path, time, verifyPath, 0, Budget.default())
        when {
            matchVal is Result.Ok -> {
                val anchor = matchVal.okValue()
                Result.Ok<VerifiedPath, Error>(VerifiedPath.new(endEntity, anchor, path))
            }
            matchVal is Result.Err && matchVal.errValue() is ControlFlow.Break -> {
                val errValueVal = matchVal.errValue()
                val err = errValueVal.cfBreakValue()
                Result.Err<VerifiedPath, Error>(err)
            }
            matchVal is Result.Err && matchVal.errValue() is ControlFlow.Continue -> {
                val errValueVal1 = matchVal.errValue()
                val err1 = errValueVal1.cfContinueValue()
                Result.Err<VerifiedPath, Error>(err1)
            }
            else -> error("unreachable")
        }
    }
}

public fun <V : ExtendedKeyUsageValidator> ChainOptions<V>.buildChainInner(path: PartialPath, time: UnixTime, verifyPath: (VerifiedPath) -> Result<Unit, Error>?, subCaCount: Int, budget: Budget): Result<TrustAnchor, ControlFlow<Error, Error>> {
    if (this.distrustedSpkis.contains(path.head().spki.asSliceLessSafe())) {
        return Result.Err<TrustAnchor, ControlFlow<Error, Error>>(fromControlFlowErrorError(Error.CertDistrusted))
    }
    val role = path.node().role()
    when (val tryResult = checkIssuerIndependentProperties(path.head(), time, role, subCaCount, this.eku)) {
        is Result.Ok<*, *> -> tryResult.okValue()
        is Result.Err<*, *> -> return Result.Err<TrustAnchor, ControlFlow<Error, Error>>(fromControlFlowErrorError(tryResult.errValue()))
    }
    // Note: HPKP checks.
    val result =
        loopWhileNonFatalError(Error.UnknownIssuer, this.trustAnchors, closure@{ trustAnchor ->
            val trustAnchorSubject = Input.from(trustAnchor.subject.asRef())
            if (!publicValuesEq(path.head().issuer, trustAnchorSubject)) {
                return@closure Result.Err<TrustAnchor, ControlFlow<Error, Error>>(fromControlFlowErrorError(Error.UnknownIssuer))
            }
            if (this.distrustedSpkis.contains(trustAnchor.subjectPublicKeyInfo.asRef())) {
                return@closure Result.Err<TrustAnchor, ControlFlow<Error, Error>>(fromControlFlowErrorError(Error.CertDistrusted))
            }
            val node = path.node()
            when (val tryResult = this.checkSignedChain(node, time, trustAnchor, budget)) {
                is Result.Ok<*, *> -> tryResult.okValue()
                is Result.Err<*, *> -> return@closure Result.Err<TrustAnchor, ControlFlow<Error, Error>>(tryResult.errValue())
            }
            when (val tryResult = checkSignedChainNameConstraints(node, trustAnchor, budget)) {
                is Result.Ok<*, *> -> tryResult.okValue()
                is Result.Err<*, *> -> return@closure Result.Err<TrustAnchor, ControlFlow<Error, Error>>(tryResult.errValue())
            }
            val verify1 =
                when (verifyPath) {
                    null -> {
                        return@closure Result.Ok<TrustAnchor, ControlFlow<Error, Error>>(trustAnchor)
                    }
                    else -> {
                        val verify = verifyPath
                        verify
                    }
                }
            val candidate = VerifiedPath(endEntity = path.endEntity, intermediates = Intermediates.Borrowed(((path.intermediates).subList(0, path.used))), anchor = trustAnchor)
            run {
                val matchVal = verify1(candidate)
                when (matchVal) { is Result.Ok<*, *> -> {
                    Result.Ok<TrustAnchor, ControlFlow<Error, Error>>(trustAnchor)
                }; is Result.Err<*, *> -> {
                    val err = matchVal.errValue()
                    Result.Err<TrustAnchor, ControlFlow<Error, Error>>(ControlFlow.Continue<Error, Error>(err))
                } }
            }
        })
    val err1 =
        when {
            result is Result.Ok -> {
                val anchor = result.okValue()
                return Result.Ok<TrustAnchor, ControlFlow<Error, Error>>(anchor)
            }
            // Fatal errors should halt further path building.
            result is Result.Err && result.errValue() is ControlFlow.Break -> {
                val res = result
                return res
            }
            // Non-fatal errors should be carried forward as the defaultError for subsequent
            // loopWhileNonFatalError processing and only returned once all other path-building
            // options have been exhausted.
            result is Result.Err && result.errValue() is ControlFlow.Continue -> {
                val errValueVal1 = result.errValue()
                val err = errValueVal1.cfContinueValue()
                err
            }
            else -> error("unreachable")
        }
    return loopWhileNonFatalError(err1, this.intermediateCerts, closure1@{ certDer ->
        val potentialIssuer = when (val tryResult = Cert.fromDer(Input.from(certDer))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure1 Result.Err<TrustAnchor, ControlFlow<Error, Error>>(fromControlFlowErrorError(tryResult.errValue())) }
        if (!publicValuesEq(potentialIssuer.subject, path.head().issuer)) {
            return@closure1 Result.Err<TrustAnchor, ControlFlow<Error, Error>>(fromControlFlowErrorError(Error.UnknownIssuer))
        }
        // Prevent loops; see RFC 4158 section 5.2.
        if (
            path.node().iter().any({ prev ->
                publicValuesEq(potentialIssuer.spki, prev.cert.spki) && publicValuesEq(potentialIssuer.subject, prev.cert.subject)
            })
        ) {
            return@closure1 Result.Err<TrustAnchor, ControlFlow<Error, Error>>(fromControlFlowErrorError(Error.UnknownIssuer))
        }
        val nextSubCaCount =
            when (role) {
                Role.EndEntity -> subCaCount
                Role.Issuer -> subCaCount + 1
            }
        when (val tryResult = budget.consumeBuildChainCall()) {
            is Result.Ok<*, *> -> tryResult.okValue()
            is Result.Err<*, *> -> return@closure1 Result.Err<TrustAnchor, ControlFlow<Error, Error>>(fromControlFlowErrorError(tryResult.errValue()))
        }
        when (val tryResult = path.push(potentialIssuer)) {
            is Result.Ok<*, *> -> tryResult.okValue()
            is Result.Err<*, *> -> return@closure1 Result.Err<TrustAnchor, ControlFlow<Error, Error>>(tryResult.errValue())
        }
        val result1 = this.buildChainInner(path, time, verifyPath, nextSubCaCount, budget)
        if (result1.isErr()) {
            path.pop()
        }
        result1
    })
}

public fun <V : ExtendedKeyUsageValidator> ChainOptions<V>.checkSignedChain(path: PathNode, time: UnixTime, trustAnchor: TrustAnchor, budget: Budget): Result<Unit, ControlFlow<Error, Error>> {
    var spkiValue = Input.from(trustAnchor.subjectPublicKeyInfo.asRef())
    var issuerSubject = Input.from(trustAnchor.subject.asRef())
    var issuerKeyUsage = null
    // Note(Note): Consider whether to track TrustAnchor KU.
    for (path1 in path.iter()) {
        when (val tryResult = verifySignedData(this.supportedSigAlgs, spkiValue, path1.cert.signedData, budget)) {
            is Result.Ok<*, *> -> tryResult.okValue()
            is Result.Err<*, *> -> return Result.Err<Unit, ControlFlow<Error, Error>>(fromControlFlowErrorError(tryResult.errValue()))
        }
        when (val matchVal = this.revocation) {
            null -> {}
            else -> {
                val revocationOpts = matchVal
                when (val tryResult = revocationOpts.check(path1, issuerSubject, spkiValue, issuerKeyUsage, this.supportedSigAlgs, budget, time)) {
                    is Result.Ok<*, *> -> tryResult.okValue()
                    is Result.Err<*, *> -> return Result.Err<Unit, ControlFlow<Error, Error>>(fromControlFlowErrorError(tryResult.errValue()))
                }
            }
        }
        spkiValue = path1.cert.spki
        issuerSubject = path1.cert.subject
        issuerKeyUsage = path1.cert.keyUsage
    }
    return Result.Ok<Unit, ControlFlow<Error, Error>>(Unit)
}

/**
 * Path from end-entity certificate to trust anchor that's been verified.
 *
 * See [EndEntityCert.verifyForUsage] for more details on what verification entails.
 */
public open class VerifiedPath(
    internal var endEntity: EndEntityCert,
    public var intermediates: Intermediates,
    internal var anchor: TrustAnchor,
) {
    /**
     * Yields a (double-ended) iterator over the intermediate certificates in this path.
     */
    public open fun intermediateCertificates(): IntermediateIterator = IntermediateIterator(intermediates = this.intermediates.asRef())

    /**
     * Yields the end-entity certificate for this path.
     */
    public open fun endEntity(): EndEntityCert = this.endEntity

    /**
     * Yields the trust anchor for this path.
     */
    public open fun anchor(): TrustAnchor = this.anchor

    /**
     * Get the `SubjectPublicKeyInfo` of the issuer of the end-entity certificate.
     */
    public open fun issuerSpki(): SubjectPublicKeyInfoDer =
        when (val matchVal = this.intermediateCertificates().next()) {
            null -> spkiForAnchor(this.anchor)
            else -> {
                val issuer = matchVal
                issuer.subjectPublicKeyInfo()
            }
        }

    public companion object {
        public fun new(endEntity: EndEntityCert, anchor: TrustAnchor, partial: PartialPath): VerifiedPath = VerifiedPath(endEntity = endEntity, intermediates = Intermediates.Owned(certs = partial.intermediates, used = partial.used), anchor = anchor)
    }
}

/**
 * Iterator over a path's intermediate certificates.
 *
 * Implements [DoubleEndedIterator] so it can be traversed in both directions.
 */
public open class IntermediateIterator(
    /**
     * Invariant: all of these `Option`s are `Some`.
     */
    public var intermediates: List<Cert?>,
) : Iterable<Cert> {
    override fun iterator(): Iterator<Cert> =
        object : AbstractIterator<Cert>() {
            override fun computeNext() {
                when (val v = this@IntermediateIterator.next()) {
                    null -> done()
                    else -> setNext(v)
                }
            }
        }

    public open fun sizeHint(): Pair<Int, Int?> = Pair(0, null)

    public open fun next(): Cert? =
        when (val matchVal = this.intermediates.splitFirst()) {
            null -> null
            else -> {
                val head = matchVal.first
                val tail = matchVal.second
                this.intermediates = tail
                head!!
            }
        }

    public open fun nextBack(): Cert? =
        when (val matchVal = this.intermediates.splitLast()) {
            null -> null
            else -> {
                val head = matchVal.first
                val tail = matchVal.second
                this.intermediates = tail
                head!!
            }
        }

    public companion object
}

public sealed class Intermediates : AsRef<List<Cert?>> {
    public data class Owned(
        public var certs: List<Cert>,
        public var used: Int,
    ) : Intermediates()
    public data class Borrowed(
        public var value: List<Cert?>,
    ) : Intermediates()

    public override fun asRef(): List<Cert?> =
        when (this) {
            is Intermediates.Owned -> {
                val certs = this.certs
                val used = this.used
                certs[0 until used]
            }
            is Intermediates.Borrowed -> {
                val (certs1) = this
                certs1
            }
        }
}

internal fun checkSignedChainNameConstraints(path: PathNode, trustAnchor: TrustAnchor, budget: Budget): Result<Unit, ControlFlow<Error, Error>> {
    var nameConstraints = trustAnchor.nameConstraints.asRef().map({ der -> Input.from(der.asRef()) })
    for (path1 in path.iter()) {
        when (val tryResult = readAllOptional(nameConstraints, Error.BadDer, { value ->
            checkNameConstraints(value, path1, budget)
        })) {
            is Result.Ok<*, *> -> tryResult.okValue()
            is Result.Err<*, *> -> return Result.Err<Unit, ControlFlow<Error, Error>>(tryResult.errValue())
        }
        nameConstraints = path1.cert.nameConstraints
    }
    return Result.Ok<Unit, ControlFlow<Error, Error>>(Unit)
}

public open class Budget(
    public var signatures: Int,
    public var buildChainCalls: Int,
    public var nameConstraintComparisons: Int,
) {
    public open fun consumeSignature(): Result<Unit, Error> {
        this.signatures = when (val tryResult = (this.signatures.checkedSub(1)?.let { Result.Ok<Int, Error>(it) } ?: Result.Err<Int, Error>(Error.MaximumSignatureChecksExceeded))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        return Result.Ok<Unit, Error>(Unit)
    }

    public open fun consumeBuildChainCall(): Result<Unit, Error> {
        this.buildChainCalls = when (val tryResult = (this.buildChainCalls.checkedSub(1)?.let { Result.Ok<Int, Error>(it) } ?: Result.Err<Int, Error>(Error.MaximumPathBuildCallsExceeded))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        return Result.Ok<Unit, Error>(Unit)
    }

    public open fun consumeNameConstraintComparison(): Result<Unit, Error> {
        this.nameConstraintComparisons = when (val tryResult = (this.nameConstraintComparisons.checkedSub(1)?.let { Result.Ok<Int, Error>(it) } ?: Result.Err<Int, Error>(Error.MaximumNameConstraintComparisonsExceeded))) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
        return Result.Ok<Unit, Error>(Unit)
    }

    public companion object {
        public val TYPE_LAYOUT: StructTypeLayout<Budget> =
            StructTypeLayout(
                StructLayout.compute(
                    name = "Budget",
                    fields = listOf(
                        FieldSpec("signatures", 4L, 4L),
                        FieldSpec("buildChainCalls", 4L, 4L),
                        FieldSpec("nameConstraintComparisons", 4L, 4L),
                    ),
                    repr = ReprKind.RUST,
                ),
                { addr ->
                    Budget(
                        (PrimitiveLayouts.USIZE32).readNative(addr),
                        (PrimitiveLayouts.USIZE32).readNative(addr + 4L),
                        (PrimitiveLayouts.USIZE32).readNative(addr + 8L),
                    )
                },
                { addr, value ->
                    (PrimitiveLayouts.USIZE32).writeNative(addr, value.signatures)
                    (PrimitiveLayouts.USIZE32).writeNative(addr + 4L, value.buildChainCalls)
                    (PrimitiveLayouts.USIZE32).writeNative(addr + 8L, value.nameConstraintComparisons)
                },
            )

        public fun typeLayout(): StructTypeLayout<Budget> = TYPE_LAYOUT

        public fun default(): Budget = Budget(signatures = 100, buildChainCalls = 200000, nameConstraintComparisons = 250000)
    }
}

internal fun checkIssuerIndependentProperties(cert: Cert, time: UnixTime, role: Role, subCaCount: Int, eku: ExtendedKeyUsageValidator): Result<Unit, Error> {
    // Note: checkDistrust(trustAnchorSubject, trustAnchorSpki)?;
    // Note: Check signature algorithm like mozilla.pkix.
    // Note: Check SPKI like mozilla.pkix.
    // Note: check for active distrust like mozilla.pkix.
    // For cert validation, we ignore the KeyUsage extension. For CA
    // certificates, BasicConstraints.cA makes KeyUsage redundant. Firefox
    // and other common browsers do not check KeyUsage for end-entities,
    // though it would be kind of nice to ensure that a KeyUsage without
    // the keyEncipherment bit could not be used for RSA key exchange.
    when (val tryResult = cert.validity.readAll(Error.BadDer, { value -> checkValidity(value, time) })) {
        is Result.Ok<*, *> -> tryResult.okValue()
        is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue())
    }
    when (val tryResult = readAllOptional(cert.basicConstraints, Error.BadDer, { value ->
        checkBasicConstraints(value, role, subCaCount)
    })) {
        is Result.Ok<*, *> -> tryResult.okValue()
        is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue())
    }
    when (val tryResult = readAllOptional(cert.eku, Error.BadDer, { input -> checkEku(input, eku) })) {
        is Result.Ok<*, *> -> tryResult.okValue()
        is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue())
    }
    return Result.Ok<Unit, Error>(Unit)
}

internal fun checkEku(input: Reader?, eku: ExtendedKeyUsageValidator): Result<Unit, Error> =
    when {
        input != null && input.atEnd() -> Result.Err<Unit, Error>(Error.EmptyEkuExtension)
        input != null -> {
            val input1 = input
            eku.validate(KeyPurposeIdIter(input = input1))
        }
        else -> eku.validate(KeyPurposeIdIter(input = Reader.new(Input.from(listOf()))))
    }

// https://tools.ietf.org/html/rfc5280#section-4.1.2.5
internal fun checkValidity(input: Reader, time: UnixTime): Result<Unit, Error> {
    val notBefore = when (val tryResult = UnixTime.fromDer(input)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
    val notAfter = when (val tryResult = UnixTime.fromDer(input)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
    if (notBefore > notAfter) {
        return Result.Err<Unit, Error>(Error.InvalidCertValidity)
    }
    if (time < notBefore) {
        return Result.Err<Unit, Error>(Error.CertNotValidYet(time = time, notBefore = notBefore))
    }
    if (time > notAfter) {
        return Result.Err<Unit, Error>(Error.CertExpired(time = time, notAfter = notAfter))
    }
    // Note: mozilla.pkix allows the TrustDomain to check notBefore and
    // notAfter, to enforce things like a maximum validity period. We should
    // do something similar.
    return Result.Ok<Unit, Error>(Unit)
}

// https://tools.ietf.org/html/rfc5280#section-4.2.1.9
internal fun checkBasicConstraints(input: Reader?, role: Role, subCaCount: Int): Result<Unit, Error> {
    val (isCa1, pathLenConstraint1) =
        when (input) {
            null -> Pair(false, null)
            else -> {
                val input1 = input
                val isCa = when (val tryResult = Boolean.fromDer(input1)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
                // https://bugzilla.mozilla.org/showBug.cgi?id=985025: RFC 5280
                // says that a certificate must not have pathLenConstraint unless
                // it is a CA certificate, but some real-world end-entity
                // certificates have pathLenConstraint.
                val pathLenConstraint =
                    if (!input1.atEnd()) {
                        Int.from(when (val tryResult = UByte.fromDer(input1)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) })
                    } else {
                        null
                    }
                Pair(isCa, pathLenConstraint)
            }
        }
    return run {
        val matchVal = Triple(role, isCa1, pathLenConstraint1)
        when {
            matchVal.first == Role.EndEntity && matchVal.second == true -> Result.Err<Unit, Error>(Error.CaUsedAsEndEntity)
            matchVal.first == Role.Issuer && matchVal.second == false -> Result.Err<Unit, Error>(Error.EndEntityUsedAsCa)
            matchVal.first == Role.Issuer && matchVal.second == true && matchVal.third != null && subCaCount > matchVal.third!! -> {
                Result.Err<Unit, Error>(Error.PathLenConstraintViolated)
            }
            else -> Result.Ok<Unit, Error>(Unit)
        }
    }
}

/**
 * Additional context for the `RequiredEkuNotFoundContext` error variant.
 *
 * The contents of this type depend on whether the `alloc` feature is enabled.
 */
public open class RequiredEkuNotFoundContext internal constructor(
    /**
     * The required ExtendedKeyUsage.
     */
    public var required: KeyUsage,
    presentCtorArg: Vec<Vec<Int, Global>, Global>,
) {
    /**
     * The ExtendedKeyUsage OIDs present in the certificate.
     */
    public var present: Vec<Vec<Int, Global>, Global> = presentCtorArg
        internal set

    public open fun clone(): RequiredEkuNotFoundContext = RequiredEkuNotFoundContext(required, present)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is RequiredEkuNotFoundContext) return false
        if (this.required != other.required) return false
        if (this.present != other.present) return false
        return true
    }

    override fun hashCode(): Int {
        var result = this.required.hashCode()
        result = 31 * result + this.present.hashCode()
        return result
    }

    public open fun fmt(f: StringBuilder): Result<Unit, io.github.kotlinmania.rustlang.core.fmt.Error> {
        val builder = debugStructNew(f, "RequiredEkuNotFoundContext")
        builder.field("required", when (val matchVal = this.required.inner) {
            is ExtendedKeyUsage.Required -> {
                val (inner) = matchVal
                inner
            }
            is ExtendedKeyUsage.RequiredIfPresent -> {
                val (inner1) = matchVal
                inner1
            }
        })
        builder.field("present", EkuListDebug(this.present.asSlice()))
        return run {
            builder.finish()
            Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
        }
    }

    public companion object {
        public operator fun invoke(
            required: KeyUsage,
            present: Vec<Vec<Int, Global>, Global>,
        ): RequiredEkuNotFoundContext = RequiredEkuNotFoundContext(
            required = required,
            presentCtorArg = present,
        )
    }
}

public open class EkuListDebug internal constructor(
    valueCtorArg: List<Vec<Int, Global>>,
) {
    public var value: List<Vec<Int, Global>> = valueCtorArg
        internal set

    public var field0: List<Vec<Int, Global>>
        get() = value
        set(v) {
            value = v
        }

    public open fun fmt(f: StringBuilder): Result<Unit, io.github.kotlinmania.rustlang.core.fmt.Error> {
        f.append("[")
        for ((i, part) in this.value.mapIndexed { index, item -> Pair(index, item) }) {
            if (i > 0) {
                f.append(", ")
            }
            f.append("KeyPurposeId(")
            for ((j, part1) in part.mapIndexed { index, item -> Pair(index, item) }) {
                if (j > 0) {
                    f.append(".")
                }
                f.append("$part1")
            }
            f.append(")")
        }
        return run {
            f.append("]")
            Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
        }
    }

    public companion object {
        public operator fun invoke(
            value: List<Vec<Int, Global>>,
        ): EkuListDebug = EkuListDebug(
            valueCtorArg = value,
        )
    }
}

/**
 * The expected key usage of a certificate.
 *
 * This type represents the expected key usage of an end entity certificate. Although for most
 * kinds of certificates the extended key usage extension is optional (and so certificates
 * not carrying a particular value in the EKU extension are acceptable). If the extension
 * is present, the certificate MUST only be used for one of the purposes indicated.
 *
 * <https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12>
 */
public open class KeyUsage(
    public var inner: ExtendedKeyUsage,
) : ExtendedKeyUsageValidator {
    public open fun clone(): KeyUsage = KeyUsage(inner)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KeyUsage) return false
        if (this.inner != other.inner) return false
        return true
    }

    override fun hashCode(): Int = this.inner.hashCode()

    override fun toString(): String = "KeyUsage(inner=$inner)"

    /**
     * Yield the OID values of the required extended key usage.
     */
    public open fun oidValues(): Iterator<Int> =
        OidDecoder.new(when (val matchVal = this.inner) {
            is ExtendedKeyUsage.Required -> {
                val (eku) = matchVal
                eku
            }
            is ExtendedKeyUsage.RequiredIfPresent -> {
                val (eku1) = matchVal
                eku1
            }
        }.oidValue
            .asSliceLessSafe())

    // https://tools.ietf.org/html/rfc5280#section-4.2.1.12
    public override fun validate(iter: KeyPurposeIdIter): Result<Unit, Error> {
        var empty = true
        val present = Vec.new<Vec<Int, Global>>(Vec.typeLayout(PrimitiveLayouts.I32))
        for (id in iter) {
            empty = false
            val id1 = when (val tryResult = id) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
            if (this.inner.id() == id1) {
                return Result.Ok<Unit, Error>(Unit)
            }
            present.push(id1.toDecodedOid())
        }
        return run {
            val matchVal = Pair(empty, this.inner)
            when {
                matchVal.first == true && matchVal.second is ExtendedKeyUsage.RequiredIfPresent -> Result.Ok<Unit, Error>(Unit)
                else -> Result.Err<Unit, Error>(Error.RequiredEkuNotFoundContext(RequiredEkuNotFoundContext(required = KeyUsage(inner = this.inner), present = present)))
            }
        }
    }

    public companion object {
        /**
         * Construct a new [KeyUsage] as appropriate for server certificate authentication.
         *
         * As specified in <https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12>, this does not require the certificate to specify the eKU extension.
         */
        public fun serverAuth(): KeyUsage = KeyUsage.requiredIfPresent(EKU_SERVER_AUTH)

        /**
         * Construct a new [KeyUsage] as appropriate for client certificate authentication.
         *
         * As specified in <>, this does not require the certificate to specify the eKU extension.
         */
        public fun clientAuth(): KeyUsage = KeyUsage.requiredIfPresent(EKU_CLIENT_AUTH)

        /**
         * Construct a new [KeyUsage] requiring a certificate to support the specified OID.
         */
        public fun required(oid: List<UByte>): KeyUsage = KeyUsage(inner = ExtendedKeyUsage.Required(KeyPurposeId.new(oid)))

        /**
         * Construct a new [KeyUsage] requiring a certificate to support the specified OID, if the certificate has EKUs.
         */
        public fun requiredIfPresent(oid: List<UByte>): KeyUsage = KeyUsage(inner = ExtendedKeyUsage.RequiredIfPresent(KeyPurposeId.new(oid)))

        /**
         * Human-readable representation of the server authentication OID.
         */
        public val SERVER_AUTH_REPR: List<Int> = listOf(1, 3, 6, 1, 5, 5, 7, 3, 1)

        /**
         * Human-readable representation of the client authentication OID.
         */
        public val CLIENT_AUTH_REPR: List<Int> = listOf(1, 3, 6, 1, 5, 5, 7, 3, 2)
    }
}

/**
 * A trait for validating the Extended Key Usage (EKU) extensions of a certificate.
 */
public interface ExtendedKeyUsageValidator {
    /**
     * Validate the EKU values in a certificate.
     *
     * `iter` yields the EKU OIDs in the certificate, or an error if the EKU extension
     * is malformed. `validate()` should yield `Ok(())` if the EKU values match the
     * required policy, or an `Error` if they do not. Ideally the `Error` should be
     * `Error.RequiredEkuNotFoundContext` if the policy is not met.
     */
    public fun validate(iter: KeyPurposeIdIter): Result<Unit, Error>
}

/**
 * Extended Key Usage (EKU) of a certificate.
 */
public sealed class ExtendedKeyUsage {
    /**
     * The certificate must contain the specified [KeyPurposeId] as EKU.
     */
    public data class Required(
        public var value: KeyPurposeId,
    ) : ExtendedKeyUsage()

    /**
     * If the certificate has EKUs, then the specified [KeyPurposeId] must be included.
     */
    public data class RequiredIfPresent(
        public var value: KeyPurposeId,
    ) : ExtendedKeyUsage()

    public fun rustEquals(other: ExtendedKeyUsage): Boolean = this == other

    public open fun id(): KeyPurposeId =
        when (this) {
            is ExtendedKeyUsage.Required -> {
                val (id) = this
                id
            }
            is ExtendedKeyUsage.RequiredIfPresent -> {
                val (id1) = this
                id1
            }
        }
}

/**
 * Iterator over [KeyPurposeId]s, for use in [ExtendedKeyUsageValidator].
 */
public open class KeyPurposeIdIter(
    public var input: Reader,
) : Iterable<Result<KeyPurposeId, Error>>,
    AutoCloseable {
    override fun iterator(): Iterator<Result<KeyPurposeId, Error>> =
        object : AbstractIterator<Result<KeyPurposeId, Error>>() {
            override fun computeNext() {
                when (val v = this@KeyPurposeIdIter.next()) {
                    null -> done()
                    else -> setNext(v)
                }
            }
        }

    public open fun sizeHint(): Pair<Int, Int?> = Pair(0, null)

    override fun close() {
        this.drop()
    }

    public open fun next(): Result<KeyPurposeId, Error>? {
        if (this.input.atEnd()) {
            return null
        }
        return expectTag(this.input, Tag.Oid).map({ oidValue -> KeyPurposeId(oidValue = oidValue) })
    }

    public open fun drop() {
        this.input.skipToEnd()
    }

    public companion object
}

/**
 * An OID value indicating an Extended Key Usage (EKU) key purpose.
 */
public open class KeyPurposeId(
    public var oidValue: Input,
) {
    public open fun clone(): KeyPurposeId = KeyPurposeId(oidValue)

    /**
     * Yield the OID value as a sequence of `Int` components.
     */
    public open fun toDecodedOid(): Vec<Int, Global> = Vec.from(OidDecoder.new(this.oidValue.asSliceLessSafe()).toList(), PrimitiveLayouts.I32)

    public open fun fmt(f: StringBuilder): Result<Unit, io.github.kotlinmania.rustlang.core.fmt.Error> {
        f.append("KeyPurposeId(")
        val decoder = OidDecoder.new(this.oidValue.asSliceLessSafe())
        for ((i, part) in decoder.mapIndexed { index, item -> Pair(index, item) }) {
            if (i > 0) {
                f.append(".")
            }
            f.append("$part")
        }
        return run {
            f.append(")")
            Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
        }
    }

    public open fun eq(other: KeyPurposeId): Boolean = publicValuesEq(this.oidValue, other.oidValue)

    override fun equals(other: Any?): Boolean =
        when (other) {
            is KeyPurposeId -> this.eq(other)
            else -> false
        }

    public companion object {
        /**
         * Construct a new [KeyPurposeId].
         *
         * `oid` is the OBJECT IDENTIFIER in bytes.
         */
        public fun new(oid: List<UByte>): KeyPurposeId = KeyPurposeId(oidValue = Input.from(oid))
    }
}

// id-pkix            OBJECT IDENTIFIER ::= ( 1 3 6 1 5 5 7 )
// id-kp              OBJECT IDENTIFIER ::= ( id-pkix 3 )
// id-kp-serverAuth   OBJECT IDENTIFIER ::= ( id-kp 1 )
public val EKU_SERVER_AUTH: List<UByte> = listOf(((40u.toUByte() * 1u.toUByte()) + 3u.toUByte()).toUByte(), 6u.toUByte(), 1u.toUByte(), 5u.toUByte(), 5u.toUByte(), 7u.toUByte(), 3u.toUByte(), 1u.toUByte())

// id-kp-clientAuth   OBJECT IDENTIFIER ::= ( id-kp 2 )
public val EKU_CLIENT_AUTH: List<UByte> = listOf(((40u.toUByte() * 1u.toUByte()) + 3u.toUByte()).toUByte(), 6u.toUByte(), 1u.toUByte(), 5u.toUByte(), 5u.toUByte(), 7u.toUByte(), 3u.toUByte(), 2u.toUByte())

public open class OidDecoder(
    public var encoded: List<UByte>,
    public var left: Int?,
    public var first: Boolean,
) : Iterable<Int> {
    override fun iterator(): Iterator<Int> =
        object : AbstractIterator<Int>() {
            override fun computeNext() {
                when (val v = this@OidDecoder.next()) {
                    null -> done()
                    else -> setNext(v)
                }
            }
        }

    public open fun sizeHint(): Pair<Int, Int?> = Pair(0, null)

    public open fun next(): Int? {
        when (val matchVal = this.left.also { this.left = null }) {
            null -> {}
            else -> {
                val next = matchVal
                return next
            }
        }
        var cur = 0
        for ((i, byte) in this.encoded.mapIndexed { index, item -> Pair(index, item) }) {
            cur = (cur shl 8) + (byte and 0x7fu.toUByte()).toInt()
            if (byte and 0x80u.toUByte() > 0u.toUByte()) {
                continue
            }
            if (!this.first) {
                this.encoded = ((this.encoded).subList(i + 1, (this.encoded).size))
                return cur
            }
            val (cur1, next1) =
                when {
                    cur <= 39 -> Pair(0, cur)
                    cur in 40..79 -> Pair(1, cur - 40)
                    else -> Pair(2, cur - 80)
                }
            this.encoded = ((this.encoded).subList(i + 1, (this.encoded).size))
            this.first = false
            this.left = next1
            return cur1
        }
        return null
    }

    public companion object {
        public fun new(encoded: List<UByte>): OidDecoder = OidDecoder(encoded = encoded, left = null, first = true)
    }
}

internal fun <V> loopWhileNonFatalError(defaultError: Error, values: V, f: (Item) -> Result<TrustAnchor, ControlFlow<Error, Error>>): Result<TrustAnchor, ControlFlow<Error, Error>> {
    var error = defaultError
    for (v in values) {
        run {
            val matchVal = f(v)
            when {
                matchVal is Result.Ok -> {
                    val anchor = matchVal.okValue()
                    return Result.Ok<TrustAnchor, ControlFlow<Error, Error>>(anchor)
                }
                // Fatal errors should halt further looping.
                matchVal is Result.Err && matchVal.errValue() is ControlFlow.Break -> {
                    val res = matchVal
                    return res
                }
                // Non-fatal errors should be ranked by specificity and only returned
                // once all other path-building options have been exhausted.
                matchVal is Result.Err && matchVal.errValue() is ControlFlow.Continue -> {
                    val errValueVal1 = matchVal.errValue()
                    val newError = errValueVal1.cfContinueValue()
                    error = error.mostSpecific(newError)
                }
                else -> error("unreachable")
            }
        }
    }
    return Result.Err<TrustAnchor, ControlFlow<Error, Error>>(fromControlFlowErrorError(error))
}

/**
 * A path for consideration in path building.
 *
 * This represents a partial path because it does not yet contain the trust anchor. It stores
 * the end-entity certificates, and an array of intermediate certificates.
 */
public open class PartialPath(
    public var endEntity: EndEntityCert,
    /**
     * Intermediate certificates, in order from end-entity to trust anchor.
     *
     * Invariant: all values below `used` are `Some`.
     */
    public var intermediates: List<Cert>,
    /**
     * The number of `Some` values in `intermediates`.
     *
     * The next `Cert` passed to `push()` will be placed at `intermediates[used]`.
     * If this value is 0, the path contains only the end-entity certificate.
     */
    public var used: Int,
) {
    public open fun push(cert: Cert): Result<Unit, ControlFlow<Error, Error>> {
        if (this.used >= MAX_SUB_CA_COUNT) {
            return Result.Err<Unit, ControlFlow<Error, Error>>(fromControlFlowErrorError(Error.MaximumPathDepthExceeded))
        }
        this.intermediates[this.used] = cert
        this.used += 1
        return Result.Ok<Unit, ControlFlow<Error, Error>>(Unit)
    }

    public open fun pop() {
        check(this.used > 0)
        if (this.used == 0) {
            return
        }
        this.used -= 1
        this.intermediates[this.used] = null
    }

    public open fun node(): PathNode = PathNode(path = this, index = this.used, cert = this.head())

    /**
     * Current head of the path.
     */
    public open fun head(): Cert = this.get(this.used)

    // `idx` must be in the range `0 ..= self.used`; `idx` 0 thus yields the `endEntity`,
    // while subsequent indexes yield the intermediate at `self.intermediates[idx - 1]`.

    /**
     * Get the certificate at index `idx` in the path.
     */
    public open fun get(idx: Int): Cert =
        (when (idx) {
            0 -> this.endEntity
            else -> this.intermediates[idx - 1].asRef().unwrap()
        }).deref()

    public companion object {
        public fun new(endEntity: EndEntityCert): PartialPath = PartialPath(endEntity = endEntity, intermediates = emptyList(), used = 0)
    }
}

public val MAX_SUB_CA_COUNT: Int = 6

public open class PathNode(
    /**
     * The path we're iterating.
     */
    public var path: PartialPath,
    /**
     * The index of the current node in the path (input for `path.get()`).
     */
    public var index: Int,
    /**
     * The [Cert] at `index`.
     */
    public var cert: Cert,
) {
    public open fun iter(): PathIter = PathIter(path = this.path, next = this.index)

    public open fun role(): Role =
        when (this.index) {
            0 -> Role.EndEntity
            else -> Role.Issuer
        }

    public companion object
}

public open class PathIter(
    public var path: PartialPath,
    internal var next: Int?,
) : Iterable<PathNode> {
    override fun iterator(): Iterator<PathNode> =
        object : AbstractIterator<PathNode>() {
            override fun computeNext() {
                when (val v = this@PathIter.next()) {
                    null -> done()
                    else -> setNext(v)
                }
            }
        }

    public open fun sizeHint(): Pair<Int, Int?> = Pair(0, null)

    public open fun next(): PathNode? {
        val next = (this.next ?: return null)
        this.next = when (next) {
            0 -> null
            else -> next - 1
        }
        return PathNode(path = this.path, index = next, cert = this.path.get(next))
    }

    public companion object
}

public sealed class Role {
    public data object Issuer : Role()
    public data object EndEntity : Role()

    public fun rustEquals(other: Role): Boolean = this == other

    private fun kmDiscriminant(): Int =
        when (this) {
            Issuer -> 0
            EndEntity -> 1
        }

    public fun toByte(): Byte = kmDiscriminant().toByte()

    public fun toUByte(): UByte = kmDiscriminant().toUByte()

    public fun toShort(): Short = kmDiscriminant().toShort()

    public fun toUShort(): UShort = kmDiscriminant().toUShort()

    public fun toInt(): Int = kmDiscriminant()

    public fun toUInt(): UInt = kmDiscriminant().toUInt()

    public fun toLong(): Long = kmDiscriminant().toLong()

    public fun toULong(): ULong = kmDiscriminant().toULong()
}

// SPKI SEQUENCE contents (without tag/length) that should invalidate any path containing them.
public val DISTRUSTED_SPKIS: List<List<UByte>> =
    listOf(
        Base64.decode("MBAGByqGSM49AgEGBSuBBAAiA2IABOee2cBKl3PEc15RER2oWsK9XmSrN0uA4Sy8IDjsHk8OO4EvyYWeHmevsE4vi8l/dIW6ZaqRHuik5Fti1cwD1WvmeLPDjLTck3yiRg4jhFPIkpNdKdRPkeFWBrY8ztq0aA==").map { it.toUByte() },
        Base64.decode("MBAGByqGSM49AgEGBSuBBAAiA2IABDp6eGLIxE0yTd1pAzpngsDv7v5AVeaKEj+gNxujvZGUUU7hcqQz42MPAr0YgDfZ5RSfm3fblKKB35h7L+qIi3S9/o/aTBCZ7myhlWb+PvDl9rCaVWzMi6UFYd8bKkQdAQ==").map { it.toUByte() },
        Base64.decode("MBAGByqGSM49AgEGBSuBBAAiA2IABCXbqFpk05faCxBS6epUbkh77+qcnZ1ooMXq3P7vdaabtdb8AfQr+8putAvNZMB2fjb/0F2XqBPFqgxslTDnnPXwhmRo8TgGQgqlyFGECx4lJUDnkOS2VMOFLtZK8ehlfQ==").map { it.toUByte() },
        Base64.decode("MBAGByqGSM49AgEGBSuBBAAiA2IABC1W6Cmm+4LGSkaX2WCvlR6QZ66R+SbTQwbaSKiq63hptqZ+bSdCbgRCqgOzbhmI3/Y2UU7hzwf1uks/8qBmRa59MdWGatMao9JG6wsxd+6Zy3VmxRbOdICKZo+R8MR/yg==").map { it.toUByte() },
        Base64.decode("MBAGByqGSM49AgEGBSuBBAAiA2IABHOJeqDrPP3KixJAL/rwq8ThISuvje53isnuLW24P6woDF4FY4rnoqzXHDIqjjYc3rn2nEMCud2Nc9HMbKqyzAruTiFs6XndUYpK9LYm5WhM3WWAN+0MhU5MwS9M+GRtDQ==").map { it.toUByte() },
        Base64.decode("MBAGByqGSM49AgEGBSuBBAAiA2IABBOCUc1SrJKYwciq2XcyHeuX5wm9C0ygrKVdyK1R3PydFYmhWX46USDh79Yxxj4YNcrK4phppi4WMeiigYGrVmFtxF2RirwJ86sOY895KqTc7XOHvje7pWlUnxwCsnDtZw==").map { it.toUByte() },
        Base64.decode("MBAGByqGSM49AgEGBSuBBAAiA2IABKq7D7Bmas/PAfrVK/z9TCvyyzw0l95zlQ5YGbYf5pUJh0HIxJFDmzSgQxyv/lv5tMHI6K4AAfn03IrYLFnzY56WzWw9TbDO/sJsPWJRezd2E3J0P46K3XexAGTyq+XgUA==").map { it.toUByte() },
        Base64.decode("MBAGByqGSM49AgEGBSuBBAAiA2IABLnw4GNHAqacpqrdRDz9YsQbm6SyCSRpfXl052kaEm+5avs+NML9O8X0gwYfJl3CpYQ2NHMjUQQ2so8E84YjYwZ5gOJQPgJTLWVGI1pxZaJZoe9Jb3QbX97neHII5Lj67w==").map { it.toUByte() },
    )
