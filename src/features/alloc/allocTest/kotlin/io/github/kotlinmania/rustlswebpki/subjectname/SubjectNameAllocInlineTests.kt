package io.github.kotlinmania.rustlswebpki.subjectname

import io.github.kotlinmania.rustlang.alloc.string.RustAllocString
import io.github.kotlinmania.rustlswebpki.der.CONSTRUCTED
import io.github.kotlinmania.rustlswebpki.der.CONTEXT_SPECIFIC
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.untrusted.Input

public class SubjectNameAllocInlineTests {
    @kotlin.test.Test
    public fun debugNames() {
        check(RustAllocString.from((GeneralName.DnsName(Input.from("example.com".encodeToByteArray()))).toString()) == "DnsName(\"example.com\")")
        check(RustAllocString.from("${GeneralName.DirectoryName}") == "DirectoryName")
        check(RustAllocString.from("${GeneralName.IpAddress(Input.from(listOf(192, 0, 2, 1)))}") == "IpAddress(192.0.2.1)")
        check(RustAllocString.from("${GeneralName.IpAddress(Input.from(listOf(0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0d, 0xb8)))}") == "IpAddress(2001::db8)")
        check(RustAllocString.from("${GeneralName.IpAddress(Input.from(listOf(1, 2, 3, 4, 5, 6)))}") == "IpAddress([invalid: 01, 02, 03, 04, 05, 06])")
        check(RustAllocString.from((GeneralName.UniformResourceIdentifier(Input.from("https://example.com".encodeToByteArray()))).toString()) == "UniformResourceIdentifier(\"https://example.com\")")
        check(RustAllocString.from("${GeneralName.Unsupported(0x66u.toUByte())}") == "Unsupported(0x66)")
    }

    @kotlin.test.Test
    public fun nameIterEndAfterError() {
        val input = Input.from(listOf(0x30))
        val iter = NameIterator.new(input)
        check(iter.next()!!.unwrapErr() == Error.BadDer)
        check(iter.next() == null)
    }
}
