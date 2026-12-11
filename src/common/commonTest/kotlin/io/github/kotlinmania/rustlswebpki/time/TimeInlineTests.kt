// port-lint: tests time.rs
package io.github.kotlinmania.rustlswebpki.time

import io.github.kotlinmania.rustlang.core.result.Result
import io.github.kotlinmania.rustlang.core.time.Duration
import io.github.kotlinmania.rustlspkitypes.UnixTime
import io.github.kotlinmania.rustlswebpki.error.Error

// Conversions into the library's time type.

public class TimeInlineTests {
    @kotlin.test.Test
    public fun testDaysBeforeUnixEpoch() {
        check(DAYS_BEFORE_UNIX_EPOCH_AD == daysBeforeYearAd(UNIX_EPOCH_YEAR))
    }

    @kotlin.test.Test
    public fun testDaysBeforeYearSinceUnixEpoch() {
        check((Result.Ok<ULong, Error>(0uL)).rustEquals(daysBeforeYearSinceUnixEpoch(UNIX_EPOCH_YEAR)))
        check((Result.Ok<ULong, Error>(365uL)).rustEquals(daysBeforeYearSinceUnixEpoch(UNIX_EPOCH_YEAR + 1uL)))
        check((Result.Err<ULong, Error>(Error.BadDerTime)).rustEquals(daysBeforeYearSinceUnixEpoch(UNIX_EPOCH_YEAR - 1uL)))
    }

    @kotlin.test.Test
    public fun testDaysInMonth() {
        check(daysInMonth(2017uL, 1uL) == 31uL)
        check(daysInMonth(2017uL, 2uL) == 28uL)
        check(daysInMonth(2017uL, 3uL) == 31uL)
        check(daysInMonth(2017uL, 4uL) == 30uL)
        check(daysInMonth(2017uL, 5uL) == 31uL)
        check(daysInMonth(2017uL, 6uL) == 30uL)
        check(daysInMonth(2017uL, 7uL) == 31uL)
        check(daysInMonth(2017uL, 8uL) == 31uL)
        check(daysInMonth(2017uL, 9uL) == 30uL)
        check(daysInMonth(2017uL, 10uL) == 31uL)
        check(daysInMonth(2017uL, 11uL) == 30uL)
        check(daysInMonth(2017uL, 12uL) == 31uL)
        // leap cases
        check(daysInMonth(2000uL, 2uL) == 29uL)
        check(daysInMonth(2004uL, 2uL) == 29uL)
        check(daysInMonth(2016uL, 2uL) == 29uL)
        check(daysInMonth(2100uL, 2uL) == 28uL)
    }

    @kotlin.test.Test
    public fun testTimeFromYmdhmsUtc() {
        // 1969-12-31 00:00:00
        check((Result.Err<UnixTime, Error>(Error.BadDerTime)).rustEquals(timeFromYmdhmsUtc(UNIX_EPOCH_YEAR - 1uL, 1uL, 1uL, 0uL, 0uL, 0uL)))
        // 1969-12-31 23:59:59
        check((Result.Err<UnixTime, Error>(Error.BadDerTime)).rustEquals(timeFromYmdhmsUtc(UNIX_EPOCH_YEAR - 1uL, 12uL, 31uL, 23uL, 59uL, 59uL)))
        // 1970-01-01 00:00:00
        check(UnixTime.sinceUnixEpoch(Duration.fromSecs(0uL)) == timeFromYmdhmsUtc(UNIX_EPOCH_YEAR, 1uL, 1uL, 0uL, 0uL, 0uL).unwrap())
        // 1970-01-01 00:00:01
        check(UnixTime.sinceUnixEpoch(Duration.fromSecs(1uL)) == timeFromYmdhmsUtc(UNIX_EPOCH_YEAR, 1uL, 1uL, 0uL, 0uL, 1uL).unwrap())
        // 1971-01-01 00:00:00
        check(UnixTime.sinceUnixEpoch(Duration.fromSecs(365uL * 86400uL)) == timeFromYmdhmsUtc(UNIX_EPOCH_YEAR + 1uL, 1uL, 1uL, 0uL, 0uL, 0uL).unwrap())
        // year boundary
        check(UnixTime.sinceUnixEpoch(Duration.fromSecs(1483228799uL)) == timeFromYmdhmsUtc(2016uL, 12uL, 31uL, 23uL, 59uL, 59uL).unwrap())
        check(UnixTime.sinceUnixEpoch(Duration.fromSecs(1483228800uL)) == timeFromYmdhmsUtc(2017uL, 1uL, 1uL, 0uL, 0uL, 0uL).unwrap())
        // not a leap year
        check(UnixTime.sinceUnixEpoch(Duration.fromSecs(1492449162uL)) == timeFromYmdhmsUtc(2017uL, 4uL, 17uL, 17uL, 12uL, 42uL).unwrap())
        // leap year, post-feb
        check(UnixTime.sinceUnixEpoch(Duration.fromSecs(1460913162uL)) == timeFromYmdhmsUtc(2016uL, 4uL, 17uL, 17uL, 12uL, 42uL).unwrap())
    }
}
