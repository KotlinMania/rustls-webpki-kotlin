// port-lint: source time.rs
package io.github.kotlinmania.rustlswebpki.time

import io.github.kotlinmania.rustlang.core.ops.range.RangeInclusive
import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.time.Duration
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.rustlswebpki.der.Tag
import io.github.kotlinmania.rustlswebpki.der.nested
import io.github.kotlinmania.rustlswebpki.error.DerTypeId
import io.github.kotlinmania.rustlswebpki.error.Error
import io.github.kotlinmania.untrusted.Reader

// Conversions into the library's time type.

public fun fromDerUnixTime(input: Reader): Result<UnixTime, Error> {
    fun readDigit(inner: Reader): Result<ULong, Error> {
        val DIGIT: RangeInclusive<UByte> = RangeInclusive(48u.toUByte(), 57u.toUByte(), false)
        val b = when (val tryResult = inner.readByte().mapErr({ Error.BadDerTime })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ULong, Error>(tryResult.errValue()) }
        if (DIGIT.contains(b)) {
            return Result.Ok<ULong, Error>(((b - DIGIT.start()).toUByte()).toULong())
        }
        return Result.Err<ULong, Error>(Error.BadDerTime)
    }
    fun readTwoDigits(inner: Reader, min: ULong, max: ULong): Result<ULong, Error> {
        val hi = when (val tryResult = readDigit(inner)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ULong, Error>(tryResult.errValue()) }
        val lo = when (val tryResult = readDigit(inner)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<ULong, Error>(tryResult.errValue()) }
        val value = (hi * 10uL) + lo
        if (value < min || value > max) {
            return Result.Err<ULong, Error>(Error.BadDerTime)
        }
        return Result.Ok<ULong, Error>(value)
    }
    val isUtcTime = input.peek(Tag.UTCTime.into())
    val expectedTag =
        if (isUtcTime) {
            Tag.UTCTime
        } else {
            Tag.GeneralizedTime
        }
    return nested(input, expectedTag, Error.TrailingData(UnixTime.TYPE_ID), closure@{ value ->
        val (yearHi, yearLo) =
            if (isUtcTime) {
                val lo = when (val tryResult = readTwoDigits(value, 0uL, 99uL)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err<UnixTime, Error>(tryResult.errValue()) }
                val hi =
                    if (lo >= 50uL) {
                        19
                    } else {
                        20
                    }
                Pair(hi, lo)
            } else {
                val hi1 = when (val tryResult = readTwoDigits(value, 0uL, 99uL)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err<UnixTime, Error>(tryResult.errValue()) }
                val lo1 = when (val tryResult = readTwoDigits(value, 0uL, 99uL)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err<UnixTime, Error>(tryResult.errValue()) }
                Pair(hi1, lo1)
            }
        val year = (yearHi * 100uL) + yearLo
        val month = when (val tryResult = readTwoDigits(value, 1uL, 12uL)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err<UnixTime, Error>(tryResult.errValue()) }
        val daysInMonth = daysInMonth(year, month)
        val dayOfMonth = when (val tryResult = readTwoDigits(value, 1uL, daysInMonth)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err<UnixTime, Error>(tryResult.errValue()) }
        val hours = when (val tryResult = readTwoDigits(value, 0uL, 23uL)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err<UnixTime, Error>(tryResult.errValue()) }
        val minutes = when (val tryResult = readTwoDigits(value, 0uL, 59uL)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err<UnixTime, Error>(tryResult.errValue()) }
        val seconds = when (val tryResult = readTwoDigits(value, 0uL, 59uL)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err<UnixTime, Error>(tryResult.errValue()) }
        val timeZone = when (val tryResult = value.readByte().mapErr({ Error.BadDerTime })) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return@closure Result.Err<UnixTime, Error>(tryResult.errValue()) }
        if (timeZone != 90u.toUByte()) {
            return@closure Result.Err<UnixTime, Error>(Error.BadDerTime)
        }
        timeFromYmdhmsUtc(year, month, dayOfMonth, hours, minutes, seconds)
    })
}

public val TYPE_ID: DerTypeId = DerTypeId.Time

public fun timeFromYmdhmsUtc(year: ULong, month: ULong, dayOfMonth: ULong, hours: ULong, minutes: ULong, seconds: ULong): Result<UnixTime, Error> {
    val JAN: ULong = 31uL
    val MAR: ULong = 31uL
    val APR: ULong = 30uL
    val MAY: ULong = 31uL
    val JUN: ULong = 30uL
    val JUL: ULong = 31uL
    val AUG: ULong = 31uL
    val SEP: ULong = 30uL
    val OCT: ULong = 31uL
    val NOV: ULong = 30uL
    val daysBeforeYearSinceUnixEpoch = when (val tryResult = daysBeforeYearSinceUnixEpoch(year)) { is Result.Ok<*, *> -> tryResult.okValue(); is Result.Err<*, *> -> return Result.Err<UnixTime, Error>(tryResult.errValue()) }
    val feb = daysInFeb(year)
    val daysBeforeMonthInYear =
        when (month) {
            1uL -> 0
            2uL -> JAN
            3uL -> JAN + feb
            4uL -> JAN + feb + MAR
            5uL -> JAN + feb + MAR + APR
            6uL -> JAN + feb + MAR + APR + MAY
            7uL -> JAN + feb + MAR + APR + MAY + JUN
            8uL -> JAN + feb + MAR + APR + MAY + JUN + JUL
            9uL -> JAN + feb + MAR + APR + MAY + JUN + JUL + AUG
            10uL -> JAN + feb + MAR + APR + MAY + JUN + JUL + AUG + SEP
            11uL -> JAN + feb + MAR + APR + MAY + JUN + JUL + AUG + SEP + OCT
            12uL -> JAN + feb + MAR + APR + MAY + JUN + JUL + AUG + SEP + OCT + NOV
            else -> error("unreachable")
        }
    val daysBefore = daysBeforeYearSinceUnixEpoch + daysBeforeMonthInYear + dayOfMonth - 1uL
    val secondsSinceUnixEpoch = (daysBefore * 24uL * 60uL * 60uL) + (hours * 60uL * 60uL) + (minutes * 60uL) + seconds
    return Result.Ok<UnixTime, Error>(UnixTime.sinceUnixEpoch(Duration.fromSecs(secondsSinceUnixEpoch)))
}

internal fun daysBeforeYearSinceUnixEpoch(year: ULong): Result<ULong, Error> {
    // We don't support dates before January 1, 1970 because that is the
    // Unix epoch. It is likely that other software won't deal well with
    // certificates that have dates before the epoch.
    if (year < UNIX_EPOCH_YEAR) {
        return Result.Err<ULong, Error>(Error.BadDerTime)
    }
    val daysBeforeYearAd = daysBeforeYearAd(year)
    check(daysBeforeYearAd >= DAYS_BEFORE_UNIX_EPOCH_AD)
    return Result.Ok<ULong, Error>(daysBeforeYearAd - DAYS_BEFORE_UNIX_EPOCH_AD)
}

public val UNIX_EPOCH_YEAR: ULong = 1970uL

internal fun daysBeforeYearAd(year: ULong): ULong {
    return ((year - 1uL) * 365uL) + ((year - 1uL) / 4uL) - ((year - 1uL) / 100uL) + ((year - 1uL) / 400uL)
    // except years divisible by 400.
}

public fun daysInMonth(year: ULong, month: ULong): ULong =
    when (month) {
        1uL, 3uL, 5uL, 7uL, 8uL, 10uL, 12uL -> 31uL
        4uL, 6uL, 9uL, 11uL -> 30uL
        2uL -> daysInFeb(year)
        else -> error("unreachable")
    }

internal fun daysInFeb(year: ULong): ULong =
    if ((year % 4uL == 0uL) && ((year % 100uL != 0uL) || (year % 400uL == 0uL))) {
        29uL
    } else {
        28uL
    }

/**
 * All the days up to and including 1969, plus the 477 leap days since AD began
 * (calculated in Gregorian rules).
 */
public val DAYS_BEFORE_UNIX_EPOCH_AD: ULong = 1969uL * 365uL + 477uL
