// port-lint: tests tests/better_tls.rs
package io.github.kotlinmania.rustlswebpki.bettertls

import io.github.kotlinmania.base64.engine.Engine
import io.github.kotlinmania.base64.engine.generalpurpose.GeneralPurpose
import io.github.kotlinmania.bzip2.read.BzDecoder
import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.string.RustAllocString
import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.core.mem.PrimitiveLayouts
import io.github.kotlinmania.rustlang.core.slice.len
import io.github.kotlinmania.rustlang.core.str.len
import io.github.kotlinmania.rustlang.core.time.Duration
import io.github.kotlinmania.rustlang.std.fs.File
import io.github.kotlinmania.rustlspkitypes.CertificateDer
import io.github.kotlinmania.rustlspkitypes.SignatureVerificationAlgorithm
import io.github.kotlinmania.rustlspkitypes.TrustAnchor
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.rustlspkitypes.servername.ServerName
import io.github.kotlinmania.rustlswebpki.endentity.EndEntityCert
import io.github.kotlinmania.rustlswebpki.ring.ECDSA_P256_SHA256
import io.github.kotlinmania.rustlswebpki.trustanchor.anchorFromTrustedCert
import io.github.kotlinmania.rustlswebpki.verifycert.KeyUsage
import io.github.kotlinmania.serdecore.de.Deserialize
import io.github.kotlinmania.serdejson.fromReader

// All of the BetterTLS testcases use P256 keys.
public val ALGS: List<SignatureVerificationAlgorithm> = listOf(ECDSA_P256_SHA256, io.github.kotlinmania.rustlswebpki.awslcrs.ECDSA_P256_SHA256)

internal fun runTestsuite(suiteName: String, suite: BetterTlsSuite, roots: List<TrustAnchor>) {
    for (testcase in suite.testCases) {
        println("Testing $suiteName test case ${testcase.id}")
        val certsDer = testcase.certsDer()
        val eeDer = CertificateDer.from(certsDer.get(0).asSlice())
        val intermediates = Vec.from(((certsDer).asSlice().subList(1, (certsDer).len())).map({ cert -> CertificateDer.from(cert.asSlice()) }).toList())
        val eeCert = EndEntityCert.tryFrom(eeDer).expect("invalid end entity cert")
        // Set the time to the time of test case generation. This ensures that the test case
        // certificates won't expire.
        val now = UnixTime.sinceUnixEpoch(Duration.fromSecs(1691788832uL))
        val result =
            eeCert.verifyForUsage(ALGS, roots, intermediates, now, KeyUsage.serverAuth(), null, null).andThen({
                eeCert.verifyIsValidForSubjectName(ServerName.tryFrom(testcase.hostname.asStr()).expect("invalid testcase hostname"))
            })
        when (testcase.expected) {
            ExpectedResult.Accept -> check(result.isOk()) { "expected success, got $result" }
            ExpectedResult.Reject -> {
                check(result.isErr()) { "expected failure, got $result" }
            }
        }
    }
}

internal fun testdata(): BetterTls {
    val dataFile = File.open("third-party/bettertls/bettertls.tests.json.bz2").expect("failed to open data file")
    val decompressor = BzDecoder.new(dataFile)
    val betterTls: BetterTls = fromReader(decompressor).expect("invalid test JSON")
    println("Testing BetterTLS revision ${betterTls.revision}")
    return betterTls
}

public open class BetterTls(
    public var revision: RustAllocString,
    public var root: RustAllocString,
    public var suites: MutableMap<RustAllocString, BetterTlsSuite>,
) {
    override fun toString(): String = "BetterTls(revision=$revision, root=$root, suites=$suites)"

    public open fun rootDer(): Vec<UByte, Global> = GeneralPurpose.STANDARD.decode(this.root).expect("invalid trust anchor base64")

    public companion object
}

public open class BetterTlsSuite internal constructor(
    testCasesCtorArg: Vec<BetterTlsTest, Global>,
) {
    public var testCases: Vec<BetterTlsTest, Global> = testCasesCtorArg
        internal set

    override fun toString(): String = "BetterTlsSuite(testCases=$testCases)"

    public companion object {
        public operator fun invoke(
            testCases: Vec<BetterTlsTest, Global>,
        ): BetterTlsSuite = BetterTlsSuite(
            testCasesCtorArg = testCases,
        )
    }
}

public open class BetterTlsTest internal constructor(
    public var id: UInt,
    certificatesCtorArg: Vec<RustAllocString, Global>,
    public var hostname: RustAllocString,
    public var expected: ExpectedResult,
) {
    public var certificates: Vec<RustAllocString, Global> = certificatesCtorArg
        internal set

    override fun toString(): String = "BetterTlsTest(id=$id, certificates=$certificates, hostname=$hostname, expected=$expected)"

    public open fun certsDer(): Vec<Vec<UByte, Global>, Global> =
        Vec.from(this.certificates.map({ cert ->
            GeneralPurpose.STANDARD.decode(cert).expect("invalid cert base64")
        }).toList(), Vec.typeLayout(PrimitiveLayouts.U8))

    public companion object {
        public operator fun invoke(
            id: UInt,
            certificates: Vec<RustAllocString, Global>,
            hostname: RustAllocString,
            expected: ExpectedResult,
        ): BetterTlsTest = BetterTlsTest(
            id = id,
            certificatesCtorArg = certificates,
            hostname = hostname,
            expected = expected,
        )
    }
}

public sealed class ExpectedResult {
    public data object Accept : ExpectedResult()
    public data object Reject : ExpectedResult()

    private fun kmDiscriminant(): Int =
        when (this) {
            Accept -> 0
            Reject -> 1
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

public class BetterTlsTests {
    // Runs slower than other unit tests - opt-in with `cargo test - - - - include - ignored`
    @kotlin.test.Test
    public fun pathBuilding() {
        val betterTls = testdata()
        val rootDer = betterTls.rootDer()
        val rootDer1 = CertificateDer.from(rootDer.asSlice())
        val roots = listOf(anchorFromTrustedCert(rootDer1).expect("invalid trust anchor"))
        val suite = "pathbuilding"
        runTestsuite(suite, (betterTls.suites.get(RustAllocString.from(suite)) ?: error("missing $suite suite")), roots)
    }

    // Runs slower than other unit tests - opt-in with `cargo test - - - - include - ignored`
    @kotlin.test.Test
    public fun nameConstraints() {
        val betterTls = testdata()
        val rootDer = betterTls.rootDer()
        val rootDer1 = CertificateDer.from(rootDer.asSlice())
        val roots = listOf(anchorFromTrustedCert(rootDer1).expect("invalid trust anchor"))
        val suite = "nameconstraints"
        runTestsuite(suite, (betterTls.suites.get(RustAllocString.from(suite)) ?: error("missing $suite suite")), roots)
    }
}
