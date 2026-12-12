package net.marblet.domain

import arrow.core.Either
import arrow.core.left
import arrow.core.right

class Password private constructor(val value: String) {
    override fun toString(): String = "[REDACTED]"

    companion object {
        fun parse(value: String): Either<IdentityError, Password> =
            if (value.codePointCount(0, value.length) in 8..64) Password(value).right()
            else IdentityError.InvalidPassword.left()
    }
}
