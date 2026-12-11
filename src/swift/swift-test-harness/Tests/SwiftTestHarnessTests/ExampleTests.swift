#if canImport(Testing)
import Testing
import RustlsWebpki

@Suite("RustlsWebpki Swift Export Tests")
struct RustlsWebpkiExportTests {
    @Test("RustlsWebpki swift module imported cleanly")
    func testSwiftModuleLoads() throws {
        #expect(Bool(true), "RustlsWebpki swift module imported cleanly")
    }
}
#elseif canImport(XCTest)
import XCTest
import RustlsWebpki

final class RustlsWebpkiExportTests: XCTestCase {
    func testSwiftModuleLoads() throws {
        XCTAssertTrue(true, "RustlsWebpki swift module imported cleanly")
    }
}
#endif
