// port-lint: tests subject_name/dns_name.rs
package io.github.kotlinmania.rustlswebpki.subjectname.dnsname

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.subjectname.Subtrees
import io.github.kotlinmania.untrusted.Input

public val PRESENTED_MATCHES_REFERENCE: List<Triple<List<UByte>, List<UByte>, Result<Boolean, Error>>> =
    listOf(
        Triple("".encodeToByteArray().map { it.toUByte() }, "a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("a".encodeToByteArray().map { it.toUByte() }, "a".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("b".encodeToByteArray().map { it.toUByte() }, "a".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.b.a".encodeToByteArray().map { it.toUByte() }, "c.b.a".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.b.a".encodeToByteArray().map { it.toUByte() }, "b.a".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.b.a".encodeToByteArray().map { it.toUByte() }, "b.a.".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("d.c.b.a".encodeToByteArray().map { it.toUByte() }, "d.c.b.a".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("d.*.b.a".encodeToByteArray().map { it.toUByte() }, "d.c.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("d.c*.b.a".encodeToByteArray().map { it.toUByte() }, "d.c.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("d.c*.b.a".encodeToByteArray().map { it.toUByte() }, "d.cc.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("abcdefghijklmnopqrstuvwxyz".encodeToByteArray().map { it.toUByte() }, "ABCDEFGHIJKLMNOPQRSTUVWXYZ".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("ABCDEFGHIJKLMNOPQRSTUVWXYZ".encodeToByteArray().map { it.toUByte() }, "abcdefghijklmnopqrstuvwxyz".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("aBc".encodeToByteArray().map { it.toUByte() }, "Abc".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("a1".encodeToByteArray().map { it.toUByte() }, "a1".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("example".encodeToByteArray().map { it.toUByte() }, "example".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("example.".encodeToByteArray().map { it.toUByte() }, "example.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("example".encodeToByteArray().map { it.toUByte() }, "example.".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("example.".encodeToByteArray().map { it.toUByte() }, "example".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("example.com".encodeToByteArray().map { it.toUByte() }, "example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("example.com.".encodeToByteArray().map { it.toUByte() }, "example.com.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("example.com".encodeToByteArray().map { it.toUByte() }, "example.com.".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("example.com.".encodeToByteArray().map { it.toUByte() }, "example.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("example.com..".encodeToByteArray().map { it.toUByte() }, "example.com.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("example.com..".encodeToByteArray().map { it.toUByte() }, "example.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("example.com...".encodeToByteArray().map { it.toUByte() }, "example.com.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("x*.b.a".encodeToByteArray().map { it.toUByte() }, "xa.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("x*.b.a".encodeToByteArray().map { it.toUByte() }, "xna.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("x*.b.a".encodeToByteArray().map { it.toUByte() }, "xn-a.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("x*.b.a".encodeToByteArray().map { it.toUByte() }, "xn--a.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("xn*.b.a".encodeToByteArray().map { it.toUByte() }, "xn--a.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("xn-*.b.a".encodeToByteArray().map { it.toUByte() }, "xn--a.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("xn--*.b.a".encodeToByteArray().map { it.toUByte() }, "xn--a.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("xn*.b.a".encodeToByteArray().map { it.toUByte() }, "xn--a.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("xn-*.b.a".encodeToByteArray().map { it.toUByte() }, "xn--a.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("xn--*.b.a".encodeToByteArray().map { it.toUByte() }, "xn--a.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("xn---*.b.a".encodeToByteArray().map { it.toUByte() }, "xn--a.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("c*.b.a".encodeToByteArray().map { it.toUByte() }, "c.b.a".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("foo.com".encodeToByteArray().map { it.toUByte() }, "foo.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("f".encodeToByteArray().map { it.toUByte() }, "f".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("i".encodeToByteArray().map { it.toUByte() }, "h".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.foo.com".encodeToByteArray().map { it.toUByte() }, "bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.test.fr".encodeToByteArray().map { it.toUByte() }, "www.test.fr".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.test.FR".encodeToByteArray().map { it.toUByte() }, "wwW.tESt.fr".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple(".uk".encodeToByteArray().map { it.toUByte() }, "f.uk".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("?.bar.foo.com".encodeToByteArray().map { it.toUByte() }, "w.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("(www|ftp).foo.com".encodeToByteArray().map { it.toUByte() }, "www.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("www.foo.com\u0000".encodeToByteArray().map { it.toUByte() }, "www.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("www.foo.com\u0000*.foo.com".encodeToByteArray().map { it.toUByte() }, "www.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("ww.house.example".encodeToByteArray().map { it.toUByte() }, "www.house.example".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("www.test.org".encodeToByteArray().map { it.toUByte() }, "test.org".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.test.org".encodeToByteArray().map { it.toUByte() }, "test.org".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.org".encodeToByteArray().map { it.toUByte() }, "test.org".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("w*.bar.foo.com".encodeToByteArray().map { it.toUByte() }, "w.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("ww*ww.bar.foo.com".encodeToByteArray().map { it.toUByte() }, "www.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("ww*ww.bar.foo.com".encodeToByteArray().map { it.toUByte() }, "wwww.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("w*w.bar.foo.com".encodeToByteArray().map { it.toUByte() }, "wwww.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("w*w.bar.foo.c0m".encodeToByteArray().map { it.toUByte() }, "wwww.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("wa*.bar.foo.com".encodeToByteArray().map { it.toUByte() }, "WALLY.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*Ly.bar.foo.com".encodeToByteArray().map { it.toUByte() }, "wally.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.test.de".encodeToByteArray().map { it.toUByte() }, "www.test.co.jp".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.jp".encodeToByteArray().map { it.toUByte() }, "www.test.co.jp".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("www.test.co.uk".encodeToByteArray().map { it.toUByte() }, "www.test.co.jp".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("www.*.co.jp".encodeToByteArray().map { it.toUByte() }, "www.test.co.jp".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("www.bar.foo.com".encodeToByteArray().map { it.toUByte() }, "www.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.foo.com".encodeToByteArray().map { it.toUByte() }, "www.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.*.foo.com".encodeToByteArray().map { it.toUByte() }, "www.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("www.bath.org".encodeToByteArray().map { it.toUByte() }, "www.bath.org".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, "xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, "www.xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, "xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("xn--poema-*.com.br".encodeToByteArray().map { it.toUByte() }, "xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("xn--*-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, "xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, "xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "foo.example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "bar.foo.example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("baz*.example.net".encodeToByteArray().map { it.toUByte() }, "baz1.example.net".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*baz.example.net".encodeToByteArray().map { it.toUByte() }, "foobaz.example.net".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("b*z.example.net".encodeToByteArray().map { it.toUByte() }, "buzz.example.net".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.test.example".encodeToByteArray().map { it.toUByte() }, "www.test.example".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example.co.uk".encodeToByteArray().map { it.toUByte() }, "test.example.co.uk".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example".encodeToByteArray().map { it.toUByte() }, "test.example".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.co.uk".encodeToByteArray().map { it.toUByte() }, "example.co.uk".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.com".encodeToByteArray().map { it.toUByte() }, "foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.us".encodeToByteArray().map { it.toUByte() }, "foo.us".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*".encodeToByteArray().map { it.toUByte() }, "foo".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, "www.xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example.xn--mgbaam7a8h".encodeToByteArray().map { it.toUByte() }, "test.example.xn--mgbaam7a8h".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.com.br".encodeToByteArray().map { it.toUByte() }, "xn--poema-9qae5a.com.br".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.xn--mgbaam7a8h".encodeToByteArray().map { it.toUByte() }, "example.xn--mgbaam7a8h".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.appspot.com".encodeToByteArray().map { it.toUByte() }, "www.appspot.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.s3.amazonaws.com".encodeToByteArray().map { it.toUByte() }, "foo.s3.amazonaws.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.*.com".encodeToByteArray().map { it.toUByte() }, "foo.example.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.bar.*.com".encodeToByteArray().map { it.toUByte() }, "foo.bar.example.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("foo.com.".encodeToByteArray().map { it.toUByte() }, "foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("foo.com".encodeToByteArray().map { it.toUByte() }, "foo.com.".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("foo.com.".encodeToByteArray().map { it.toUByte() }, "foo.com.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("f.".encodeToByteArray().map { it.toUByte() }, "f".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("f".encodeToByteArray().map { it.toUByte() }, "f.".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("f.".encodeToByteArray().map { it.toUByte() }, "f.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.bar.foo.com.".encodeToByteArray().map { it.toUByte() }, "www-3.bar.foo.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.bar.foo.com".encodeToByteArray().map { it.toUByte() }, "www-3.bar.foo.com.".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.bar.foo.com.".encodeToByteArray().map { it.toUByte() }, "www-3.bar.foo.com.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.com.".encodeToByteArray().map { it.toUByte() }, "example.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.com".encodeToByteArray().map { it.toUByte() }, "example.com.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.com.".encodeToByteArray().map { it.toUByte() }, "example.com.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.".encodeToByteArray().map { it.toUByte() }, "foo.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.".encodeToByteArray().map { it.toUByte() }, "foo".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.co.uk.".encodeToByteArray().map { it.toUByte() }, "foo.co.uk".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("*.co.uk.".encodeToByteArray().map { it.toUByte() }, "foo.co.uk.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
    )

// (presentedName, constraint, expectedMatches)
public val PRESENTED_MATCHES_CONSTRAINT: List<Triple<List<UByte>, List<UByte>, Result<Boolean, Error>>> =
    listOf(
        Triple(".".encodeToByteArray().map { it.toUByte() }, "".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("www.example.com.".encodeToByteArray().map { it.toUByte() }, "".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("www.example.com.".encodeToByteArray().map { it.toUByte() }, "www.example.com.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, ".".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedNameConstraint)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, "www.example.com.".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedNameConstraint)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, "*.example.com".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedNameConstraint)),
        Triple("".encodeToByteArray().map { it.toUByte() }, "".encodeToByteArray().map { it.toUByte() }, Result.Err<Boolean, Error>(Error.MalformedDnsIdentifier)),
        Triple("example.com".encodeToByteArray().map { it.toUByte() }, "".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, ".example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, ".EXAMPLE.COM".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, ".axample.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, ".xample.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, ".exampl.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("badexample.com".encodeToByteArray().map { it.toUByte() }, ".example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, "example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, "EXAMPLE.COM".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, "axample.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, "xample.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, "exampl.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("badexample.com".encodeToByteArray().map { it.toUByte() }, "example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, ".example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "www.example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "www.EXAMPLE.COM".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "www.axample.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, ".xample.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "xample.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, ".exampl.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "exampl.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("www.example.com".encodeToByteArray().map { it.toUByte() }, "www.example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
    )

// Per RFC 5280 4.2.1.10, a permitted dNSName subtree `www.example.com`
// covers only names formed by prepending labels to `www.example.com`.
// A wildcard SAN `*.example.com` can expand to e.g. `evil.example.com`,
// which is outside that subtree, so it must not be considered contained.
// In contrast, `*.www.example.com` only expands to names inside the
// subtree and is correctly accepted.
public val WILDCARD_CONSTRAINT_CONTAINMENT: List<Triple<List<UByte>, List<UByte>, Result<Boolean, Error>>> =
    listOf(
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "www.example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.www.example.com".encodeToByteArray().map { it.toUByte() }, "www.example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "a.b.example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.b.example.com".encodeToByteArray().map { it.toUByte() }, "a.b.example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
    )

public val WILDCARD_EXCLUDED_INTERSECTION: List<Triple<List<UByte>, List<UByte>, Result<Boolean, Error>>> =
    listOf(
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, ".example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "www.example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "www.EXAMPLE.COM".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(true)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "a.b.example.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
        Triple("*.example.com".encodeToByteArray().map { it.toUByte() }, "www.other.com".encodeToByteArray().map { it.toUByte() }, Result.Ok<Boolean, Error>(false)),
    )

public class DnsNameInlineTests {
    @kotlin.test.Test
    public fun presentedMatchesReferenceTest() {
        for ((presented, reference, expectedResult) in PRESENTED_MATCHES_REFERENCE) {
            val actualResult = presentedIdMatchesReferenceId(Input.from(presented), IdRole.Reference, Input.from(reference))
            check((actualResult).rustEquals(expectedResult))
        }
    }

    @kotlin.test.Test
    public fun presentedMatchesConstraintTest() {
        for ((presented, constraint, expectedResult) in PRESENTED_MATCHES_CONSTRAINT) {
            val actualResult = presentedIdMatchesReferenceId(Input.from(presented), IdRole.NameConstraint(Subtrees.Permitted), Input.from(constraint))
            check((actualResult).rustEquals(expectedResult))
        }
    }

    @kotlin.test.Test
    public fun wildcardSanNotContainedInConstraint() {
        for ((presented, constraint, expectedResult) in WILDCARD_CONSTRAINT_CONTAINMENT) {
            val actualResult = presentedIdMatchesReferenceId(Input.from(presented), IdRole.NameConstraint(Subtrees.Permitted), Input.from(constraint))
            check((actualResult).rustEquals(expectedResult))
        }
    }

    // For excluded subtrees, a wildcard SAN must be treated as matching if
    // any of its expansions could fall inside the excluded subtree
    // (CVE-2025-61727). This is the opposite polarity from the containment
    // test used for permitted subtrees.
    @kotlin.test.Test
    public fun wildcardSanCouldMatchExcludedSubtree() {
        for ((presented, constraint, expectedResult) in WILDCARD_EXCLUDED_INTERSECTION) {
            val actualResult = presentedIdMatchesReferenceId(Input.from(presented), IdRole.NameConstraint(Subtrees.Excluded), Input.from(constraint))
            check((actualResult).rustEquals(expectedResult))
        }
    }
}
