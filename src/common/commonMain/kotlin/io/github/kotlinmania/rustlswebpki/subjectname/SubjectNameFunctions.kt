package io.github.kotlinmania.rustlswebpki.subjectname

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlswebpki.der.Tag
import io.github.kotlinmania.rustlswebpki.der.expectTag
import io.github.kotlinmania.rustlswebpki.der.readAll
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.rustlswebpki.subjectname.dnsname.IdRole
import io.github.kotlinmania.rustlswebpki.subjectname.dnsname.presentedIdMatchesReferenceId
import io.github.kotlinmania.rustlswebpki.subjectname.ipaddress.presentedIdMatchesConstraint
import io.github.kotlinmania.rustlswebpki.verifycert.Budget
import io.github.kotlinmania.rustlswebpki.verifycert.PathNode
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

// https://tools.ietf.org/html/rfc5280#section-4.2.1.10
public fun checkNameConstraints(constraints: Reader?, path: PathNode, budget: Budget): Result<Unit, Error> {
    fun parseSubtrees(inner: Reader, subtreesTag: Tag): Result<Input?, Error> {
        if (!inner.peek(subtreesTag.into())) {
            return Result.Ok<Input?, Error>(null)
        }
        return expectTag(inner, subtreesTag).map({ it })
    }
    val constraints1 =
        when (constraints) {
            null -> {
                return Result.Ok<Unit, Error>(Unit)
            }
            else -> {
                val input = constraints
                input
            }
        }
    val permittedSubtrees = when (val tryResult = parseSubtrees(constraints1, Tag.ContextSpecificConstructed0)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
    val excludedSubtrees = when (val tryResult = parseSubtrees(constraints1, Tag.ContextSpecificConstructed1)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<Unit, Error>(tryResult.errValue()) }
    for (path1 in path.iter()) {
        val result =
            NameIterator.new(path1.cert.subjectAltName).findMap(
                closure@{ result ->
                    val name1 =
                        when (result) { is Result.Ok<*, *> -> {
                            val name = result.okValue()
                            name
                        }; is Result.Err<*, *> -> {
                            val err = result.errValue()
                            return@closure Result.Err(err)
                        } }
                    checkPresentedIdConformsToConstraints(name1, permittedSubtrees, excludedSubtrees, budget)
                },
            )
        if (result is Result.Err) {
            val err = result.errValue()
            return Result.Err<Unit, Error>(err)
        }
        val result1 = checkPresentedIdConformsToConstraints(GeneralName.DirectoryName, permittedSubtrees, excludedSubtrees, budget)
        if (result1 is Result.Err) {
            val err1 = result1.errValue()
            return Result.Err<Unit, Error>(err1)
        }
    }
    return Result.Ok<Unit, Error>(Unit)
}

internal fun checkPresentedIdConformsToConstraints(name: GeneralName, permittedSubtrees: Input?, excludedSubtrees: Input?, budget: Budget): Result<Unit, Error>? {
    fun generalSubtree(input: Reader): Result<GeneralName, Error> {
        return readAll(when (val tryResult = expectTag(input, Tag.Sequence)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<GeneralName, Error>(tryResult.errValue()) }, GeneralName.TYPE_ID, { wArg0 -> GeneralName.fromDer(wArg0) })
    }
    val subtrees = listOf(Pair(Subtrees.Permitted, permittedSubtrees), Pair(Subtrees.Excluded, excludedSubtrees))
    for ((subtrees1, constraints) in subtrees) {
        var constraints2 =
            when (constraints) {
                null -> {
                    continue
                }
                else -> {
                    val constraints1 = constraints
                    Reader.new(constraints1)
                }
            }
        var hasPermittedSubtreesMatch = false
        var hasPermittedSubtreesMismatch = false
        while (!constraints2.atEnd()) {
            when (val matchVal = budget.consumeNameConstraintComparison()) {
                is Result.Err -> {
                    val e = matchVal.errValue()
                    return Result.Err(e)
                }
                else -> {}
            }
            // http://tools.ietf.org/html/rfc5280#section-4.2.1.10: "Within this
            // profile, the minimum and maximum fields are not used with any name
            // forms, thus, the minimum MUST be zero, and maximum MUST be absent."
            //
            // Since the default value isn't allowed to be encoded according to the
            // DER encoding rules for DEFAULT, this is equivalent to saying that
            // neither minimum or maximum must be encoded.
            val base1 =
                run {
                    val matchVal1 = generalSubtree(constraints2)
                    when (matchVal1) { is Result.Ok<*, *> -> {
                        val base = matchVal1.okValue()
                        base
                    }; is Result.Err<*, *> -> {
                        val err = matchVal1.errValue()
                        return Result.Err(err)
                    } }
                }
            // Avoid having a catch-all branch here which might fail open on new variants
            val matches =
                run {
                    val matchVal2 = Pair(name, base1)
                    when {
                        matchVal2.first is GeneralName.DnsName && matchVal2.second is GeneralName.DnsName -> {
                            val (name1) = matchVal2.first as GeneralName.DnsName
                            val (base2) = matchVal2.second as GeneralName.DnsName
                            presentedIdMatchesReferenceId(name1, IdRole.NameConstraint(subtrees1), base2)
                        }
                        matchVal2.first is GeneralName.DnsName -> {
                            continue
                        }
                        matchVal2.first == GeneralName.DirectoryName && matchVal2.second == GeneralName.DirectoryName -> Result.Ok(when (subtrees1) {
                            Subtrees.Permitted -> false
                            Subtrees.Excluded -> true
                        })
                        matchVal2.first == GeneralName.DirectoryName -> {
                            continue
                        }
                        matchVal2.first is GeneralName.IpAddress && matchVal2.second is GeneralName.IpAddress -> {
                            val (name2) = matchVal2.first as GeneralName.IpAddress
                            val (base3) = matchVal2.second as GeneralName.IpAddress
                            presentedIdMatchesConstraint(name2, base3)
                        }
                        matchVal2.first is GeneralName.IpAddress -> {
                            continue
                        }
                        // We currently don't support URI constraints -- fail closed for now.
                        //
                        // Rejection is achieved by not matching any PermittedSubtrees, and matching all
                        // ExcludedSubtrees.
                        matchVal2.first is GeneralName.UniformResourceIdentifier && matchVal2.second is GeneralName.UniformResourceIdentifier -> Result.Ok(when (subtrees1) {
                            Subtrees.Permitted -> false
                            Subtrees.Excluded -> true
                        })
                        matchVal2.first is GeneralName.UniformResourceIdentifier -> {
                            continue
                        }
                        // RFC 4280 says "If a name constraints extension that is marked as
                        // critical imposes constraints on a particular name form, and an
                        // instance of that name form appears in the subject field or
                        // subjectAltName extension of a subsequent certificate, then the
                        // application MUST either process the constraint or reject the
                        // certificate." Later, the CABForum agreed to support non-critical
                        // constraints, so it is important to reject the cert without
                        // considering whether the name constraint it critical.
                        matchVal2.first is GeneralName.Unsupported && matchVal2.second is GeneralName.Unsupported && (matchVal2.first as GeneralName.Unsupported).value == (matchVal2.second as GeneralName.Unsupported).value -> {
                            Result.Err(Error.NameConstraintViolation)
                        }
                        else -> {
                            continue
                        }
                    }
                }
            run {
                val matchVal3 = Pair(subtrees1, matches)
                when {
                    matchVal3.first == Subtrees.Permitted && matchVal3.second is Result.Ok && (matchVal3.second as Result.Ok<*, *>).okValue() == true -> {
                        hasPermittedSubtreesMatch = true
                    }
                    matchVal3.first == Subtrees.Permitted && matchVal3.second is Result.Ok && (matchVal3.second as Result.Ok<*, *>).okValue() == false -> {
                        hasPermittedSubtreesMismatch = true
                    }
                    matchVal3.first == Subtrees.Excluded && matchVal3.second is Result.Ok && (matchVal3.second as Result.Ok<*, *>).okValue() == true -> {
                        return Result.Err(Error.NameConstraintViolation)
                    }
                    matchVal3.first == Subtrees.Excluded && matchVal3.second is Result.Ok && (matchVal3.second as Result.Ok<*, *>).okValue() == false -> Unit
                    else -> {
                        val err1 = matchVal3.second.errValue()
                        return Result.Err(err1)
                    }
                }
            }
        }
        if (hasPermittedSubtreesMismatch && !hasPermittedSubtreesMatch) {
            // If there was any entry of the given type in permittedSubtrees, then
            // it required that at least one of them must match. Since none of them
            // did, we have a failure.
            return Result.Err(Error.NameConstraintViolation)
        }
    }
    return null
}
