package be.nabu.authn.webeid;

import be.nabu.authn.webeid.persistence.WebEidChallenge;
import be.nabu.authn.persistence.SubjectAuthentication;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.persistence.LockModeType;
import jakarta.transaction.Transactional;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

@ApplicationScoped
@Transactional(Transactional.TxType.REQUIRES_NEW)
public class WebEidChallenges {
	private static final SecureRandom RANDOM = new SecureRandom();
	private static final int VALID_SECONDS = 90;

	@Inject
	private EntityManager em;

	WebEidLogin.Challenge issue(String audience, byte[] browser, String flow, UUID subjectId) {
		var now = Instant.now();
		var expiresAt = now.plusSeconds(VALID_SECONDS);
		if (flow != null) {
			var auth = em.find(SubjectAuthentication.class, authenticationId(flow));
			if (auth == null || !audience.equals(auth.getAudience()) || !now.isBefore(auth.getExpiresAt())) {
				throw new IllegalStateException("Web eID login flow unavailable");
			}
			subjectId = auth.getIdentifier() == null ? null : auth.getSubject().getId();
			if (auth.getExpiresAt().isBefore(expiresAt)) {
				expiresAt = auth.getExpiresAt();
			}
		}
		var nonce = new byte[32];
		RANDOM.nextBytes(nonce);
		var row = new WebEidChallenge(now, expiresAt, audience, browser, Base64.getEncoder().encodeToString(nonce),
			flow == null ? null : WebEidProvider.digest(flow), subjectId);
		em.persist(row);
		return new WebEidLogin.Challenge(row.getId(), row.getNonce(), expiresAt);
	}

	Claim claim(UUID id, String audience, byte[] browser, String flow, UUID subjectId) {
		var row = em.find(WebEidChallenge.class, id, LockModeType.PESSIMISTIC_WRITE);
		if (row == null || !row.matches(Instant.now(), audience, browser, flow == null ? null : WebEidProvider.digest(flow), subjectId)) {
			return null;
		}
		em.remove(row);
		return new Claim(row.getNonce(), row.getExpiresAt(), row.getSubjectId(), flow == null ? null : authenticationId(flow));
	}

	/** Schedule on the host. Claimed state is deleted before network I/O; abandoned rows expire here. */
	public int expire() {
		return em.createQuery("delete from WebEidChallenge c where c.expiresAt <= :now")
			.setParameter("now", Instant.now()).executeUpdate();
	}

	private static UUID authenticationId(String flow) {
		return UUID.fromString(flow.substring(0, 36));
	}

	record Claim(String nonce, Instant expiresAt, UUID subjectId, UUID authenticationId) {
		@Override public String toString() { return "WebEidClaim[redacted]"; }
	}
}
