package net.marblet.domain

sealed interface IdentityError {
    data object InvalidLoginId : IdentityError
    data object InvalidPassword : IdentityError
    data object DuplicateLoginId : IdentityError
    data object InvalidCredentials : IdentityError
    data object Unauthenticated : IdentityError
    data object Unavailable : IdentityError
}
