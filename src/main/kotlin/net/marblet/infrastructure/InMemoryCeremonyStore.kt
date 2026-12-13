package net.marblet.infrastructure

import arrow.core.Either
import arrow.core.right
import net.marblet.domain.IdentityError
import net.marblet.usecase.*
import java.time.Clock

class InMemoryCeremonyStore(private val clock: Clock) : CeremonyStore {
    private val pending = mutableMapOf<String, PendingCeremony>()

    @Synchronized
    override fun put(pending: PendingCeremony): Either<IdentityError, Unit> {
        this.pending.entries.removeIf { clock.instant() >= it.value.expiresAt }
        this.pending[pending.id] = pending
        return Unit.right()
    }

    @Synchronized
    override fun take(id: String): Either<IdentityError, PendingCeremony?> = pending.remove(id).right()
}
