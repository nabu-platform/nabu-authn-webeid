package be.nabu.authn.webeid;

import be.nabu.authn.webeid.api.WebEidEnrollmentAuthorizer;
import be.nabu.authn.Directory;
import be.nabu.authn.SignIn;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/** Host adapter boundary, not a published HTTP resource. Never call with a caller-selected boundary. */
@ApplicationScoped
@Transactional(Transactional.TxType.NEVER)
public class WebEidLogin {
	private static final System.Logger LOG = System.getLogger(WebEidLogin.class.getName());
	private static final Pattern BROWSER = Pattern.compile("[A-Za-z0-9_-]{43}");
	private static final Pattern FLOW = Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\\.[A-Za-z0-9_-]{43}");

	@Inject
	private SignIn signIn;
	@Inject
	private Directory directory;
	@Inject
	private WebEidChallenges challenges;
	@Inject
	private WebEidProvider provider;
	@Inject
	private Instance<WebEidEnrollmentAuthorizer> enrollment;

	public record Challenge(UUID id, String nonce, Instant expiresAt) {
		@Override public String toString() { return "WebEidChallenge[redacted]"; }
	}

	public record LoginStart(String flow, Challenge challenge) {
		@Override public String toString() { return "WebEidLoginStart[redacted]"; }
	}

	/** browserBinding is host session state, not a value accepted from request JSON. */
	public Optional<LoginStart> begin(SignIn.Boundary boundary, String identifier, String deviceCredential,
			String origin, String browserBinding) {
		if (!accepts(origin, browserBinding)) {
			return Optional.empty();
		}
		return signIn.begin(boundary, identifier, deviceCredential).map(flow -> new LoginStart(flow,
			challenges.issue(boundary.audience(), WebEidProvider.digest(browserBinding), flow, null)));
	}

	public Optional<SignIn.SessionTokens> complete(SignIn.Boundary boundary, String flow, UUID id, String authToken,
			String deviceCredential, String origin, String browserBinding) {
		if (!accepts(origin, browserBinding) || id == null || flow == null || flow.length() != 80 || !FLOW.matcher(flow).matches()) {
			return Optional.empty();
		}
		try {
			var claim = challenges.claim(id, boundary.audience(), WebEidProvider.digest(browserBinding), flow, null);
			if (claim == null || claim.subjectId() == null) {
				return Optional.empty();
			}
			// Core's combined submit API uses operationProof() to predict primary choices. Do not opt in to operation proof.
			return provider.validate(claim, boundary.audience(), authToken)
				.filter(proof -> signIn.check(boundary, flow, deviceCredential, WebEidProvider.KEY, null, proof))
				.flatMap(proof -> signIn.finishSession(boundary, flow, deviceCredential));
		}
		catch (RuntimeException exception) {
			LOG.log(System.Logger.Level.WARNING, "webeid_login_completion_failed");
			throw new IllegalStateException("Web eID login unavailable");
		}
	}

	/** The host must authorize its actor for the exact existing subject at both enrollment calls. */
	public Optional<Challenge> beginEnrollment(SignIn.Boundary boundary, UUID subjectId, String origin, String browserBinding) {
		return subjectId != null && accepts(origin, browserBinding) && authorized(boundary, subjectId)
			? Optional.of(challenges.issue(boundary.audience(), WebEidProvider.digest(browserBinding), null, subjectId)) : Optional.empty();
	}

	/** Fresh proof of the certificate is necessary but is never authority to bind it to a subject. */
	public Optional<UUID> completeEnrollment(SignIn.Boundary boundary, UUID subjectId, UUID id, String authToken,
			String origin, String browserBinding) {
		if (subjectId == null || id == null || !accepts(origin, browserBinding) || !authorized(boundary, subjectId)) {
			return Optional.empty();
		}
		try {
			var claim = challenges.claim(id, boundary.audience(), WebEidProvider.digest(browserBinding), null, subjectId);
			return claim == null ? Optional.empty() : provider.validate(claim, boundary.audience(), authToken)
				.filter(proof -> authorized(boundary, subjectId))
				.map(proof -> directory.enroll(subjectId, WebEidProvider.KEY, proof));
		}
		catch (RuntimeException exception) {
			LOG.log(System.Logger.Level.WARNING, "webeid_enrollment_completion_failed");
			throw new IllegalStateException("Web eID enrollment unavailable");
		}
	}

	private boolean authorized(SignIn.Boundary boundary, UUID subjectId) {
		try {
			return enrollment.isResolvable() && enrollment.get().allows(boundary.audience(), subjectId);
		}
		catch (RuntimeException exception) {
			LOG.log(System.Logger.Level.WARNING, "webeid_enrollment_authorization_failed");
			return false;
		}
	}

	private boolean accepts(String origin, String browserBinding) {
		return browserBinding != null && browserBinding.length() == 43 && BROWSER.matcher(browserBinding).matches() && provider.acceptsOrigin(origin);
	}
}
