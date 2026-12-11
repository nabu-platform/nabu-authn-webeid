package be.nabu.authn.webeid.fixture;

import be.nabu.authn.Directory;
import be.nabu.authn.webeid.WebEidLogin;
import be.nabu.authn.webeid.WebEidProvider;
import be.nabu.authn.webeid.WebEidMigrations;
import be.nabu.authn.api.Factor;
import be.nabu.authn.webeid.api.WebEidEnrollmentAuthorizer;
import io.quarkus.arc.properties.IfBuildProperty;
import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Singleton;
import jakarta.transaction.Status;
import jakarta.transaction.TransactionSynchronizationRegistry;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import javax.sql.DataSource;

@ApplicationScoped
@IfBuildProperty(name = "fixture.webeid.enabled", stringValue = "true")
public class FixtureWiring {
	private static final ThreadLocal<UUID> BOOTSTRAP_AUTHORITY = new ThreadLocal<>();
	private CardFixture cards;
	private List<String> sessions;

	@Produces @Singleton
	WebEidProvider.Configuration validator() throws Exception {
		if (!Files.isDirectory(Path.of(System.getProperty("fixture.secrets")))) {
			throw new IllegalStateException("Run-owned fixture directory is required");
		}
		cards = new CardFixture();
		return cards.configuration();
	}

	@Produces WebEidEnrollmentAuthorizer authorize() { return (audience, subject) -> subject.equals(BOOTSTRAP_AUTHORITY.get()); }

	String binding(String presented) {
		return presented == null || !sessions.contains(presented) ? null : presented;
	}

	void setup(@Observes @jakarta.annotation.Priority(200) StartupEvent event, DataSource db, Directory directory, WebEidLogin login,
			WebEidProvider.Configuration configuration, TransactionSynchronizationRegistry transactions) throws Exception {
		if (transactions.getTransactionStatus() != Status.STATUS_NO_TRANSACTION) {
			throw new IllegalStateException("Unexpected bootstrap transaction");
		}
		var migrations = WebEidMigrations.configure(db, "public");
		migrations.migrate();
		migrations.validate();
		if (migrations.migrate().migrationsExecuted != 0) {
			throw new IllegalStateException("Fixture migration is not repeatable");
		}
		sessions = List.of(random(), random());
		var directoryPath = Path.of(System.getProperty("fixture.secrets"));
		Files.write(directoryPath.resolve("sessions"), sessions);
		var method = Set.of(WebEidProvider.KEY);
		var slot = new Directory.Requirement(1, Factor.POSSESSION, WebEidProvider.STRENGTH, 30, method);
		var reuse = new Directory.Requirement(1, Factor.POSSESSION, WebEidProvider.STRENGTH, 120, method, true, false);
		var policy = directory.publishPolicy("fixture.webeid", Map.of("login", List.of(new Directory.EvidencePath(false, List.of(slot))),
			"fixture-read", List.of(new Directory.EvidencePath(false, List.of(reuse)))), null);
		var subject = directory.provision(policy, null, "allowed");
		var denied = directory.provision(null, null, "policy-denied");
		var rollback = directory.provision(policy, null, "rollback");
		var card = cards.card(CardFixture.Profile.AUTHENTICATION);
		var otherCard = cards.card(CardFixture.Profile.AUTHENTICATION);
		var broken = cards.card(CardFixture.Profile.WRONG_ISSUER);
		var rollbackCard = cards.card(CardFixture.Profile.AUTHENTICATION);
		writeCard(directoryPath, "allowed", card);
		writeCard(directoryPath, "denied", otherCard);
		writeCard(directoryPath, "untrusted", broken);
		writeCard(directoryPath, "rollback", rollbackCard);
		Files.writeString(directoryPath.resolve("fingerprint"), HexFormat.of().formatHex(
			java.security.MessageDigest.getInstance("SHA-256").digest(rollbackCard.cert().getEncoded())));
		enroll(login, subject, card);
		enroll(login, denied, otherCard);
		installFailure(db);
		BOOTSTRAP_AUTHORITY.set(rollback);
		try {
			var challenge = login.beginEnrollment(FixtureHost.APP, rollback, FixtureHost.ORIGIN.toString(), sessions.getFirst()).orElseThrow();
			var token = rollbackCard.token(challenge);
			try {
				login.completeEnrollment(FixtureHost.APP, rollback, challenge.id(), token, FixtureHost.ORIGIN.toString(), sessions.getFirst());
				throw new AssertionError("Expected JTA rollback");
			}
			catch (IllegalStateException failure) {
				if (!"Web eID enrollment unavailable".equals(failure.getMessage()) || failure.getCause() != null) {
					throw new IllegalStateException("Unsafe enrollment failure");
				}
				System.getLogger(getClass().getName()).log(System.Logger.Level.INFO, "fixture_sanitized_enrollment_rollback");
			}
			if (login.completeEnrollment(FixtureHost.APP, rollback, challenge.id(), token, FixtureHost.ORIGIN.toString(), sessions.getFirst()).isPresent()) {
				throw new AssertionError("Rolled back enrollment restored the challenge");
			}
		}
		finally {
			BOOTSTRAP_AUTHORITY.remove();
			try (var connection = db.getConnection(); var sql = connection.createStatement()) {
				sql.execute("drop trigger fixture_enrollment_error on subject_credential_webeid");
			}
		}
	}

	int requests() { return cards.requests(); }

	void stop(@Observes ShutdownEvent event) { if (cards != null) cards.close(); }

	private void enroll(WebEidLogin login, UUID subject, CardFixture.Card card) throws Exception {
		BOOTSTRAP_AUTHORITY.set(subject);
		try {
			var challenge = login.beginEnrollment(FixtureHost.APP, subject, FixtureHost.ORIGIN.toString(), sessions.getFirst()).orElseThrow();
			login.completeEnrollment(FixtureHost.APP, subject, challenge.id(), card.token(challenge), FixtureHost.ORIGIN.toString(), sessions.getFirst()).orElseThrow();
		}
		finally {
			BOOTSTRAP_AUTHORITY.remove();
		}
	}

	private static void installFailure(DataSource db) throws Exception {
		try (var connection = db.getConnection(); var sql = connection.createStatement()) {
			sql.execute("create function fixture_enrollment_error() returns trigger language plpgsql as $$ begin "
				+ "raise exception 'fixture forced enrollment error' using detail = encode(new.fingerprint,'hex') || ' WEBEID_PRIVATE_DN_MARKER'; end $$");
			sql.execute("create trigger fixture_enrollment_error before insert on subject_credential_webeid for each row execute function fixture_enrollment_error()");
		}
	}

	private static void writeCard(Path directory, String name, CardFixture.Card card) throws Exception {
		Files.write(directory.resolve(name + ".key"), card.key().getPrivate().getEncoded());
		Files.writeString(directory.resolve(name + ".cert"), Base64.getEncoder().encodeToString(card.cert().getEncoded()));
	}

	private static String random() {
		var bytes = new byte[32];
		new SecureRandom().nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}
}
