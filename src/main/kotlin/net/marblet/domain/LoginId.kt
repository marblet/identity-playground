package net.marblet.domain

import arrow.core.Either
import arrow.core.left
import arrow.core.right

@JvmInline
value class LoginId private constructor(val value: String) {
    companion object {
        fun parse(value: String): Either<IdentityError, LoginId> =
            if (value.matches(Regex("[a-z0-9]{8,32}"))) LoginId(value).right()
            else IdentityError.InvalidLoginId.left()
    }
}
