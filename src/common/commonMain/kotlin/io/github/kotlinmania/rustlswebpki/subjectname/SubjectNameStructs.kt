package io.github.kotlinmania.rustlswebpki.subjectname

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.slice.chunksExact
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.untrusted.Input
import io.github.kotlinmania.untrusted.Reader

public open class NameIterator(
    public var subjectAltName: Reader?,
) : Iterable<Result<GeneralName, Error>> {
    override fun iterator(): Iterator<Result<GeneralName, Error>> =
        object : AbstractIterator<Result<GeneralName, Error>>() {
            override fun computeNext() {
                when (val v = this@NameIterator.next()) {
                    null -> done()
                    else -> setNext(v)
                }
            }
        }

    public open fun sizeHint(): Pair<Int, Int?> = Pair(0, null)

    public open fun next(): Result<GeneralName, Error>? {
        val subjectAltName = when (val tryResult = this.subjectAltName) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err(tryResult.errValue()); else -> error("Unexpected Result variant: $tryResult") }
        // https://bugzilla.mozilla.org/showBug.cgi?id=1143085: An empty
        // subjectAltName is not legal, but some certificates have an empty
        // subjectAltName. Since we don't support CN-IDs, the certificate
        // will be rejected either way, but checking `atEnd` before
        // attempting to parse the first entry allows us to return a better
        // error code.
        if (subjectAltName.atEnd()) {
            this.subjectAltName = null
            return null
        }
        val err1 =
            run {
                val matchVal = GeneralName.fromDer(subjectAltName)
                when (matchVal) { is Result.Ok<*, *> -> {
                    val name = matchVal.okValue()
                    return Result.Ok(name)
                }; is Result.Err<*, *> -> {
                    val err = matchVal.errValue()
                    err
                } }
            }
        // Make sure we don't yield any items after this error.
        this.subjectAltName = null
        return Result.Err(err1)
    }

    public companion object {
        public fun new(subjectAltName: Input?): NameIterator = NameIterator(subjectAltName = subjectAltName?.let({ Reader.new(it) }))
    }
}

public open class IpAddrSlice(
    public var value: List<UByte>,
) {
    public var field0: List<UByte>
        get() = value
        set(v) {
            value = v
        }

    public open fun fmt(f: StringBuilder): Result<Unit, io.github.kotlinmania.rustlang.core.fmt.Error> =
        when (this.value.size) {
            4 -> {
                var first = true
                for (byte in this.value) {
                    when (first) {
                        true -> first = false
                        false -> f.append(".")
                    }
                    f.append("$byte")
                }
                Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
            }
            16 -> {
                var (first1, skipping) = Pair(true, false)
                for (group in this.value.chunksExact(2)) {
                    run {
                        val matchVal = Triple(first1, group == listOf(0, 0), skipping)
                        when {
                            matchVal.first == true -> first1 = false
                            matchVal.first == false && matchVal.second == false && matchVal.third == false -> f.append(":")
                            matchVal.first == false && matchVal.second == true -> {
                                skipping = true
                                continue
                            }
                            else -> {
                                skipping = false
                                f.append("::")
                            }
                        }
                    }
                    if (group[0] != 0u.toUByte()) {
                        f.append("${group[0]}")
                    }
                    when (group[0]) {
                        0u.toUByte() -> f.append("${group[1]}")
                        else -> f.append("${group[1]}")
                    }
                }
                Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
            }
            else -> {
                f.append("[invalid: ")
                var first2 = true
                for (byte1 in this.value) {
                    when (first2) {
                        true -> first2 = false
                        false -> f.append(", ")
                    }
                    f.append("$byte1")
                }
                run {
                    f.append("]")
                    Result.Ok<Unit, io.github.kotlinmania.rustlang.core.fmt.Error>(Unit)
                }
            }
        }

    public companion object
}
