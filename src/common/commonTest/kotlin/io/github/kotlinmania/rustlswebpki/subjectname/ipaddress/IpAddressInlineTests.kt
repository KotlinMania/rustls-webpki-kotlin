// port-lint: tests subject_name/ip_address.rs
package io.github.kotlinmania.rustlswebpki.subjectname.ipaddress

import io.github.kotlinmania.rustlang.alloc.vec.Vec
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.untrusted.Input

public class IpAddressInlineTests {
    @kotlin.test.Test
    public fun presentedIdMatchesConstraintIpv4Test() {
        val namesAndConstraints = Vec.from(listOf(Triple(listOf(0xC0, 0x00, 0x02, 0x00), listOf(0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00), Result.Ok(true)), Triple(listOf(0xC0, 0x00, 0x02, 0x01), listOf(0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00), Result.Ok(true)), Triple(listOf(0xC0, 0x00, 0x02, 0xFF), listOf(0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00), Result.Ok(true)), Triple(listOf(0xC0, 0x00, 0x01, 0xFF), listOf(0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00), Result.Ok(false)), Triple(listOf(0xC0, 0x00, 0x03, 0x00), listOf(0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00), Result.Ok(false))))
        for ((name, constraint, matchResult) in namesAndConstraints) {
            check((presentedIdMatchesConstraint(Input.from(name), Input.from(constraint))).rustEquals(matchResult))
        }
        // Invalid name length (shorter)
        check((presentedIdMatchesConstraint(Input.from(listOf(0xC0, 0x00, 0x02)), Input.from(listOf(0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00)))).rustEquals(Result.Err<Boolean, Error>(Error.BadDer)))
        // Invalid name length (longer)
        check((presentedIdMatchesConstraint(Input.from(listOf(0xC0, 0x00, 0x02, 0x00, 0x00)), Input.from(listOf(0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00)))).rustEquals(Result.Err<Boolean, Error>(Error.BadDer)))
        // Unmatching constraint size (shorter)
        check((presentedIdMatchesConstraint(Input.from(listOf(0xC0, 0x00, 0x02, 0x00)), Input.from(listOf(0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF)))).rustEquals(Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)))
        // Unmatching constraint size (longer)
        check((presentedIdMatchesConstraint(Input.from(listOf(0xC0, 0x00, 0x02, 0x00)), Input.from(listOf(0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00, 0x00)))).rustEquals(Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)))
        // Unmatching constraint size (IPv6 constraint for IPv4 address)
        check((presentedIdMatchesConstraint(Input.from(listOf(0xC0, 0x00, 0x02, 0x00)), Input.from(listOf(
            0x20,
            0x01,
            0x0D,
            0xB8,
            0xAB,
            0xCD,
            0x00,
            0x12,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        )))).rustEquals(Result.Ok<Boolean, Error>(false)))
    }

    @kotlin.test.Test
    public fun presentedIdMatchesConstraintIpv6Test() {
        val namesAndConstraints =
            Vec.from(listOf(Triple(listOf(0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00), listOf(
                0x20,
                0x01,
                0x0D,
                0xB8,
                0xAB,
                0xCD,
                0x00,
                0x12,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            ), Result.Ok(true)), Triple(listOf(0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01), listOf(
                0x20,
                0x01,
                0x0D,
                0xB8,
                0xAB,
                0xCD,
                0x00,
                0x12,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            ), Result.Ok(true)), Triple(listOf(0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x12, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF), listOf(
                0x20,
                0x01,
                0x0D,
                0xB8,
                0xAB,
                0xCD,
                0x00,
                0x12,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            ), Result.Ok(true)), Triple(listOf(0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00), listOf(
                0x20,
                0x01,
                0x0D,
                0xB8,
                0xAB,
                0xCD,
                0x00,
                0x12,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            ), Result.Ok(false)), Triple(listOf(0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x13, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00), listOf(
                0x20,
                0x01,
                0x0D,
                0xB8,
                0xAB,
                0xCD,
                0x00,
                0x12,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0xFF,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
            ), Result.Ok(false))))
        for ((name, constraint, matchResult) in namesAndConstraints) {
            check((presentedIdMatchesConstraint(Input.from(name), Input.from(constraint))).rustEquals(matchResult))
        }
        // Invalid name length (shorter)
        check((presentedIdMatchesConstraint(Input.from(listOf(0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)), Input.from(listOf(
            0x20,
            0x01,
            0x0D,
            0xB8,
            0xAB,
            0xCD,
            0x00,
            0x12,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        )))).rustEquals(Result.Err<Boolean, Error>(Error.BadDer)))
        // Invalid name length (longer)
        check((presentedIdMatchesConstraint(Input.from(listOf(0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)), Input.from(listOf(
            0x20,
            0x01,
            0x0D,
            0xB8,
            0xAB,
            0xCD,
            0x00,
            0x12,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        )))).rustEquals(Result.Err<Boolean, Error>(Error.BadDer)))
        // Unmatching constraint size (shorter)
        check((presentedIdMatchesConstraint(Input.from(listOf(0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)), Input.from(listOf(
            0x20,
            0x01,
            0x0D,
            0xB8,
            0xAB,
            0xCD,
            0x00,
            0x12,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        )))).rustEquals(Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)))
        // Unmatching constraint size (longer)
        check((presentedIdMatchesConstraint(Input.from(listOf(0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)), Input.from(listOf(
            0x20,
            0x01,
            0x0D,
            0xB8,
            0xAB,
            0xCD,
            0x00,
            0x12,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
            0x00,
        )))).rustEquals(Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)))
        // Unmatching constraint size (IPv4 constraint for IPv6 address)
        check((presentedIdMatchesConstraint(Input.from(listOf(0x20, 0x01, 0x0D, 0xB8, 0xAB, 0xCD, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)), Input.from(listOf(0xC0, 0x00, 0x02, 0x00, 0xFF, 0xFF, 0xFF, 0x00)))).rustEquals(Result.Ok<Boolean, Error>(false)))
    }

    @kotlin.test.Test
    public fun testPresentedIdMatchesReferenceId() {
        check(!presentedIdMatchesReferenceId(Input.from(listOf()), Input.from(listOf())))
        check(!presentedIdMatchesReferenceId(Input.from(listOf(0x01)), Input.from(listOf())))
        check(!presentedIdMatchesReferenceId(Input.from(listOf()), Input.from(listOf(0x01))))
        check(presentedIdMatchesReferenceId(Input.from(listOf(1, 2, 3, 4)), Input.from(listOf(1, 2, 3, 4))))
        check(!presentedIdMatchesReferenceId(Input.from(listOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)), Input.from(listOf(1, 2, 3, 4))))
        check(!presentedIdMatchesReferenceId(Input.from(listOf(1, 2, 3, 4)), Input.from(listOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16))))
        check(presentedIdMatchesReferenceId(Input.from(listOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)), Input.from(listOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16))))
    }

    @kotlin.test.Test
    public fun presentedIdMatchesConstraintRejectsIncorrectLengthArguments() {
        // wrong length names
        check((presentedIdMatchesConstraint(Input.from("\u0000\u0000\u0000".encodeToByteArray()), Input.from("".encodeToByteArray()))).rustEquals(Result.Err<Boolean, Error>(Error.BadDer)))
        check((presentedIdMatchesConstraint(Input.from("\u0000\u0000\u0000\u0000\u0000".encodeToByteArray()), Input.from("".encodeToByteArray()))).rustEquals(Result.Err<Boolean, Error>(Error.BadDer)))
        check((presentedIdMatchesConstraint(Input.from("\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000".encodeToByteArray()), Input.from("".encodeToByteArray()))).rustEquals(Result.Err<Boolean, Error>(Error.BadDer)))
        check((presentedIdMatchesConstraint(Input.from("\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000".encodeToByteArray()), Input.from("".encodeToByteArray()))).rustEquals(Result.Err<Boolean, Error>(Error.BadDer)))
        // wrong length constraints
        check((presentedIdMatchesConstraint(Input.from("\u0000\u0000\u0000\u0000".encodeToByteArray()), Input.from("\u0000\u0000\u0000\u0000ÿÿÿ".encodeToByteArray()))).rustEquals(Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)))
        check((presentedIdMatchesConstraint(Input.from("\u0000\u0000\u0000\u0000".encodeToByteArray()), Input.from("\u0000\u0000\u0000\u0000ÿÿÿÿ\u0000".encodeToByteArray()))).rustEquals(Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)))
        check((presentedIdMatchesConstraint(Input.from("\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000".encodeToByteArray()), Input.from("\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000ÿÿÿÿÿÿÿÿÿÿÿÿÿÿÿ".encodeToByteArray()))).rustEquals(Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)))
        check((presentedIdMatchesConstraint(Input.from("\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000".encodeToByteArray()), Input.from("\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000ÿÿÿÿÿÿÿÿÿÿÿÿÿÿÿÿÿ".encodeToByteArray()))).rustEquals(Result.Err<Boolean, Error>(Error.InvalidNetworkMaskConstraint)))
        // ipv4-length not considered for ipv6-length name, and vv
        check((presentedIdMatchesConstraint(Input.from("\u0000\u0000\u0000\u0000".encodeToByteArray()), Input.from("\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000ÿÿÿÿÿÿÿÿÿÿÿÿÿÿÿÿ".encodeToByteArray()))).rustEquals(Result.Ok<Boolean, Error>(false)))
        check((presentedIdMatchesConstraint(Input.from("\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000\u0000".encodeToByteArray()), Input.from("\u0000\u0000\u0000\u0000ÿÿÿÿ".encodeToByteArray()))).rustEquals(Result.Ok<Boolean, Error>(false)))
    }
}
