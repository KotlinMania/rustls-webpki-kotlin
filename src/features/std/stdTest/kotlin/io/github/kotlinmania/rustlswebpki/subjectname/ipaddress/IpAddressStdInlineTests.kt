// port-lint: tests subject_name/ip_address.rs
package io.github.kotlinmania.rustlswebpki.subjectname.ipaddress

import io.github.kotlinmania.rustlang.core.net.ipaddr.IpAddr
import io.github.kotlinmania.rustlang.core.net.parser.fromStrIpAddr
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.untrusted.Input

// (presentedAddress, constraintAddress, constraintMask, expectedResult)
public val PRESENTED_MATCHES_CONSTRAINT: List<List<Any?>> =
    listOf(
        listOf("2001:db8::", "8.8.8.8", "255.255.255.255", Result.Ok(false)),
        listOf("8.8.8.8", "2001:db8::", "ffff::", Result.Ok(false)),
        listOf("8.8.8.8", "8.8.8.8", "255.255.255.1", Result.Err(Error.InvalidNetworkMaskConstraint)),
        listOf("8.8.8.8", "8.8.8.8", "255.255.0.255", Result.Err(Error.InvalidNetworkMaskConstraint)),
        listOf("8.8.8.8", "8.8.8.8", "255.0.255.255", Result.Err(Error.InvalidNetworkMaskConstraint)),
        listOf("8.8.8.8", "8.8.8.8", "0.255.255.255", Result.Err(Error.InvalidNetworkMaskConstraint)),
        listOf("8.8.8.8", "8.8.8.8", "1.255.255.255", Result.Err(Error.InvalidNetworkMaskConstraint)),
        listOf("8.8.8.8", "8.8.8.8", "128.128.128.128", Result.Err(Error.InvalidNetworkMaskConstraint)),
        listOf("8.8.8.8", "8.8.8.8", "255.255.255.255", Result.Ok(true)),
        listOf("8.8.8.9", "8.8.8.8", "255.255.255.255", Result.Ok(false)),
        listOf("8.8.8.9", "8.8.8.8", "255.255.255.254", Result.Ok(true)),
        listOf("8.8.8.10", "8.8.8.8", "255.255.255.254", Result.Ok(false)),
        listOf("8.8.8.10", "8.8.8.8", "255.255.255.0", Result.Ok(true)),
        listOf("8.8.15.10", "8.8.8.8", "255.255.248.0", Result.Ok(true)),
        listOf("8.8.16.10", "8.8.8.8", "255.255.248.0", Result.Ok(false)),
        listOf("8.8.16.10", "8.8.8.8", "255.255.0.0", Result.Ok(true)),
        listOf("8.31.16.10", "8.8.8.8", "255.224.0.0", Result.Ok(true)),
        listOf("8.32.16.10", "8.8.8.8", "255.224.0.0", Result.Ok(false)),
        listOf("8.32.16.10", "8.8.8.8", "255.0.0.0", Result.Ok(true)),
        listOf("63.32.16.10", "8.8.8.8", "192.0.0.0", Result.Ok(true)),
        listOf("64.32.16.10", "8.8.8.8", "192.0.0.0", Result.Ok(false)),
        listOf("64.32.16.10", "8.8.8.8", "0.0.0.0", Result.Ok(true)),
        listOf("2001:db8::", "2001:db8::", "fffe:ffff::", Result.Err(Error.InvalidNetworkMaskConstraint)),
        listOf("2001:db8::", "2001:db8::", "ffff:fdff::", Result.Err(Error.InvalidNetworkMaskConstraint)),
        listOf("2001:db8::", "2001:db8::", "ffff:feff::", Result.Err(Error.InvalidNetworkMaskConstraint)),
        listOf("2001:db8::", "2001:db8::", "ffff:fcff::", Result.Err(Error.InvalidNetworkMaskConstraint)),
        listOf("2001:db8::", "2001:db8::", "7fff:ffff::", Result.Err(Error.InvalidNetworkMaskConstraint)),
        listOf("2001:db8::", "2001:db8::", "ffff:ffff::", Result.Ok(true)),
        listOf("2001:db9::", "2001:db8::", "ffff:ffff::", Result.Ok(false)),
        listOf("2001:db9::", "2001:db8::", "ffff:fffe::", Result.Ok(true)),
        listOf("2001:dba::", "2001:db8::", "ffff:fffe::", Result.Ok(false)),
        listOf("2001:dba::", "2001:db8::", "ffff:ff00::", Result.Ok(true)),
        listOf("2001:dca::", "2001:db8::", "ffff:fe00::", Result.Ok(true)),
        listOf("2001:fca::", "2001:db8::", "ffff:fe00::", Result.Ok(false)),
        listOf("2001:fca::", "2001:db8::", "ffff:0000::", Result.Ok(true)),
        listOf("2000:fca::", "2001:db8::", "fffe:0000::", Result.Ok(true)),
        listOf("2003:fca::", "2001:db8::", "fffe:0000::", Result.Ok(false)),
        listOf("2003:fca::", "2001:db8::", "ff00:0000::", Result.Ok(true)),
        listOf("1003:fca::", "2001:db8::", "e000:0000::", Result.Ok(false)),
        listOf("1003:fca::", "2001:db8::", "0000:0000::", Result.Ok(true)),
    )

public class IpAddressStdAllocTestsInlineTests {
    @kotlin.test.Test
    public fun presentedMatchesConstraintTest() {
        for ((presented, constraintAddress, constraintMask, expectedResult) in PRESENTED_MATCHES_CONSTRAINT) {
            val presentedBytes: List<UByte> =
                when (val matchVal = fromStrIpAddr(presented).unwrap()) {
                    is IpAddr.V4 -> {
                        val (p) = matchVal
                        p.octets()
                    }
                    is IpAddr.V6 -> {
                        val (p1) = matchVal
                        p1.octets()
                    }
                }
            val caBytes: List<UByte> =
                when (val matchVal1 = fromStrIpAddr(constraintAddress).unwrap()) {
                    is IpAddr.V4 -> {
                        val (ca) = matchVal1
                        ca.octets()
                    }
                    is IpAddr.V6 -> {
                        val (ca1) = matchVal1
                        ca1.octets()
                    }
                }
            val cmBytes: List<UByte> =
                when (val matchVal2 = fromStrIpAddr(constraintMask).unwrap()) {
                    is IpAddr.V4 -> {
                        val (cm) = matchVal2
                        cm.octets()
                    }
                    is IpAddr.V6 -> {
                        val (cm1) = matchVal2
                        cm1.octets()
                    }
                }
            val constraintBytes = listOf(caBytes, cmBytes).concat()
            val actualResult = presentedIdMatchesConstraint(Input.from(presentedBytes), Input.from(constraintBytes))
            check((actualResult).rustEquals(expectedResult))
        }
    }
}
