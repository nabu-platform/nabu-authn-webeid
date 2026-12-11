package be.nabu.authn.webeid;

import be.nabu.authn.webeid.persistence.WebEidCredential;
import be.nabu.authn.api.Factor;
import be.nabu.authn.api.ProofProvider;
import eu.webeid.security.exceptions.AuthTokenException;
import eu.webeid.security.validator.AuthTokenValidator;
import eu.webeid.security.validator.AuthTokenValidatorBuilder;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x509.CertificatePolicies;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.slf4j.LoggerFactory;

@ApplicationScoped
public class WebEidProvider implements ProofProvider {
	public static final Key KEY = new Key("nabu.webeid");
	public static final String STRENGTH = KEY.name();
	private static final String CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";
	private static final System.Logger LOG = System.getLogger(WebEidProvider.class.getName());

	@Inject
	private EntityManager em;

	@Inject
	private Configuration configuration;

	public static final class Configuration {
		private final String origin;
		private final ASN1ObjectIdentifier cardPolicy;
		private final AuthTokenValidator validator;

		/** One reviewed issuing intermediate and an exact, issuer-approved, nonce-capable AIA responder. */
		public Configuration(URI origin, X509Certificate issuer, URI responder, String cardPolicy) throws AuthTokenException {
			Objects.requireNonNull(origin);
			Objects.requireNonNull(issuer);
			Objects.requireNonNull(responder);
			if (!"https".equals(origin.getScheme()) || origin.getHost() == null || origin.getUserInfo() != null
					|| !origin.toString().equals("https://" + origin.getHost().toLowerCase(java.util.Locale.ROOT)
						+ (origin.getPort() == -1 ? "" : ":" + origin.getPort()))
					|| origin.getPort() == 443 || origin.getPort() == 0 || origin.getPort() > 65535) {
				throw new IllegalArgumentException("Expected a canonical HTTPS Web eID origin");
			}
			var usage = issuer.getKeyUsage();
			if (issuer.getBasicConstraints() < 0 || usage == null || usage.length < 6 || !usage[5]
					|| issuer.getSubjectX500Principal().equals(issuer.getIssuerX500Principal())) {
				throw new IllegalArgumentException("Web eID requires an explicitly trusted issuing intermediate");
			}
			if (!("https".equals(responder.getScheme()) || "http".equals(responder.getScheme())) || responder.getHost() == null
					|| responder.getUserInfo() != null || responder.getFragment() != null) {
				throw new IllegalArgumentException("Expected an exact HTTP(S) OCSP endpoint");
			}
			this.origin = origin.toString();
			this.cardPolicy = new ASN1ObjectIdentifier(cardPolicy);
			if ("2.5.29.32.0".equals(cardPolicy)) {
				throw new IllegalArgumentException("Expected a specific smart-card authentication policy");
			}
			if (!validatorLogsSafe()) {
				throw new IllegalStateException("Disable sensitive Web eID validator logging before configuration");
			}
			this.validator = new AuthTokenValidatorBuilder().withSiteOrigin(origin).withTrustedCertificateAuthorities(issuer)
				.withAllowedOcspResponseTimeSkew(Duration.ofSeconds(30))
				.withMaxOcspResponseThisUpdateAge(Duration.ofMinutes(2))
				.withOcspClient(new BoundedOcspClient(responder)).build();
		}
	}

	@Override
	public Descriptor descriptor() { return new Descriptor(KEY, null); }

	boolean acceptsOrigin(String origin) { return configuration.origin.equals(origin); }

	@Override
	public void enroll(Credential credential, Object enrollment) {
		if (enrollment instanceof Validated proof && proof.use(credential.subjectId(), null)) {
			if (!em.createQuery("select c.id from WebEidCredential c where c.credential.subject.id = :subject "
					+ "and c.credential.revokedAt is null and c.credential.activatedAt is not null", UUID.class)
					.setParameter("subject", credential.subjectId()).setMaxResults(1).getResultList().isEmpty()) {
				throw new IllegalArgumentException("Revoke the current Web eID credential before replacement");
			}
			// Flush the base credential for the FK; suppress expected duplicate errors in PostgreSQL itself.
			em.flush();
			if (em.createNativeQuery("insert into subject_credential_webeid (id, created_at, fingerprint) values (:id, :now, :fingerprint) "
					+ "on conflict (fingerprint) do nothing")
				.setParameter("id", credential.id()).setParameter("now", Instant.now()).setParameter("fingerprint", proof.fingerprint)
				.executeUpdate() != 1) {
				throw new IllegalArgumentException("Web eID credential unavailable");
			}
		}
		else {
			throw new IllegalArgumentException("Fresh Web eID enrollment proof required");
		}
	}

	@Override
	public Optional<Evidence> verify(Check check, Object response) {
		if (check.credential() == null || !(response instanceof Validated proof) || !check.audience().equals(proof.audience)
				|| !proof.use(check.credential().subjectId(), check.authenticationId())) {
			return Optional.empty();
		}
		var binding = em.find(WebEidCredential.class, check.credential().id());
		// Core records the direct check start; the verified handoff has a three-second ceiling.
		return binding != null && MessageDigest.isEqual(binding.getFingerprint(), proof.fingerprint)
			? Optional.of(new Evidence(Factor.POSSESSION, STRENGTH, check.credential().id(), check.startedAt())) : Optional.empty();
	}

	Optional<Validated> validate(WebEidChallenges.Claim claim, String audience, String token) {
		if (token == null || token.length() > 10_000 || !Instant.now().isBefore(claim.expiresAt())) {
			return Optional.empty();
		}
		if (!validatorLogsSafe()) {
			LOG.log(System.Logger.Level.WARNING, "webeid_validator_logging_unsafe");
			return Optional.empty();
		}
		try {
			var parsed = configuration.validator.parse(token);
			if (!"web-eid:1.0".equals(parsed.getFormat())) {
				return Optional.empty();
			}
			var certificate = configuration.validator.validate(parsed, claim.nonce());
			// Narrower than upstream: this slice does not accept profiles with an absent clientAuth EKU.
			var usage = certificate.getExtendedKeyUsage();
			var policies = CertificatePolicies.fromExtensions(new JcaX509CertificateHolder(certificate).getExtensions());
			if (certificate.getBasicConstraints() >= 0 || usage == null || !usage.contains(CLIENT_AUTH)
					|| policies == null || policies.getPolicyInformation(configuration.cardPolicy) == null
					|| !Instant.now().isBefore(claim.expiresAt())) {
				return Optional.empty();
			}
			return Optional.of(new Validated(claim, audience, digest(certificate.getEncoded())));
		}
		catch (AuthTokenException | CertificateException | RuntimeException exception) {
			LOG.log(System.Logger.Level.DEBUG, "webeid_assertion_rejected");
			return Optional.empty();
		}
	}

	// Upstream 3.2.2 logs exception messages and issuer DNs inside these loggers, before returning control.
	private static boolean validatorLogsSafe() {
		var validator = LoggerFactory.getLogger("eu.webeid.security.validator.AuthTokenValidatorImpl");
		var builder = LoggerFactory.getLogger(AuthTokenValidatorBuilder.class);
		return !validator.isWarnEnabled() && !builder.isDebugEnabled();
	}

	static byte[] digest(String value) { return digest(value.getBytes(StandardCharsets.US_ASCII)); }

	private static byte[] digest(byte[] value) {
		try {
			return MessageDigest.getInstance("SHA-256").digest(value);
		}
		catch (NoSuchAlgorithmException exception) {
			LOG.log(System.Logger.Level.ERROR, "SHA-256 unavailable", exception);
			throw new IllegalStateException(exception);
		}
	}

	static final class Validated {
		private final WebEidChallenges.Claim claim;
		private final String audience;
		private final byte[] fingerprint;
		private final Instant usableUntil;
		private final AtomicBoolean used = new AtomicBoolean();

		private Validated(WebEidChallenges.Claim claim, String audience, byte[] fingerprint) {
			this.claim = claim;
			this.audience = audience;
			this.fingerprint = fingerprint;
			this.usableUntil = Instant.now().plusSeconds(3);
		}

		private boolean use(UUID subjectId, UUID authenticationId) {
			var now = Instant.now();
			return subjectId.equals(claim.subjectId()) && Objects.equals(authenticationId, claim.authenticationId())
				&& now.isBefore(claim.expiresAt()) && now.isBefore(usableUntil) && used.compareAndSet(false, true);
		}
	}
}
