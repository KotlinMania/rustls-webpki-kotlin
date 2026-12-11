package io.github.kotlinmania.rustlswebpki

import io.github.kotlinmania.untrusted.Input

internal fun publicValuesEq(a: Input, b: Input): Boolean = a.asSliceLessSafe() == b.asSliceLessSafe()
