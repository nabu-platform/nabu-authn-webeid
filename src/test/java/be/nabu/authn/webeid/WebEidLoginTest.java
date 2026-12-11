package be.nabu.authn.webeid;

import be.nabu.authn.webeid.api.WebEidEnrollmentAuthorizer;
import be.nabu.authn.AuthMigrations;
import be.nabu.authn.Catalog;
import be.nabu.authn.DatabaseAttemptLimiter;
import be.nabu.authn.Directory;
import be.nabu.authn.LoginThrottle;
import be.nabu.authn.PasswordProvider;
import be.nabu.authn.SignIn;
import be.nabu.authn.api.Factor;
import be.nabu.authn.api.LoginAdmissionFilter.Decision;
import jakarta.annotation.Priority;
import jakarta.enterprise.context.Dependent;
import jakarta.enterprise.context.RequestScoped;
import jakarta.enterprise.context.control.RequestContextController;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import jakarta.interceptor.AroundInvoke;
import jakarta.interceptor.Interceptor;
import jakarta.interceptor.InvocationContext;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import jakarta.persistence.Persistence;
import jakarta.transaction.Transactional;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.jboss.weld.environment.se.Weld;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.postgresql.ds.PGSimpleDataSource;
import static org.junit.jupiter.api.Assertions.*;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class WebEidLoginTest {
	private static final String ORIGIN = CardFixture.ORIGIN.toString();
	private static final String BROWSER = browser();
	private static final String OTHER_BROWSER = browser();
	private static final SignIn.Boundary APP = new SignIn.Boundary("test.webeid", Set.of(), true, SignIn.DeviceMode.OFF, 120, 120);
	private static final SignIn.Boundary OTHER_APP = new SignIn.Boundary("test.other", Set.of(), true, SignIn.DeviceMode.OFF, 120, 120);
	private static final ThreadLocal<EntityManager> EM = new ThreadLocal<>();
	private static EntityManagerFactory factory;
	private static WebEidProvider.Configuration configuration;
	private static UUID authorizedSubject;

	@Test
	@Timeout(90)
	void provesOneExplicitlyBoundCardThroughCore() throws Exception {
		var db = disposablePostgres();
		var core = AuthMigrations.configure(db, "public");
		var module = WebEidMigrations.configure(db, "public");
		assertEquals(1, core.migrate().migrationsExecuted);
		assertEquals(1, module.migrate().migrationsExecuted);
		core.validate();
		module.validate();
		assertEquals(0, core.migrate().migrationsExecuted);
		assertEquals(0, module.migrate().migrationsExecuted);
		try (var cards = new CardFixture(); var emf = Persistence.createEntityManagerFactory("nabu-auth-webeid-test", Map.of(
				"jakarta.persistence.nonJtaDataSource", db, "jakarta.persistence.schema-generation.database.action", "validate",
				"hibernate.hbm2ddl.halt_on_error", "true", "hibernate.jpa.compliance.query", "true"))) {
			factory = emf;
			configuration = cards.configuration();
			try (var cdi = new Weld().disableDiscovery().addBeanClasses(Catalog.class, Directory.class, SignIn.class, LoginThrottle.class,
					DatabaseAttemptLimiter.class, coreClock(), PasswordProvider.class, WebEidProvider.class, WebEidChallenges.class,
					WebEidLogin.class, LocalTransaction.class, Beans.class).initialize()) {
				var login = cdi.select(WebEidLogin.class).get();
				var directory = cdi.select(Directory.class).get();
				var signin = cdi.select(SignIn.class).get();
				var catalog = cdi.select(Catalog.class).get();
				catalog.reconcile();
				catalog.reconcile();
				var method = Set.of(WebEidProvider.KEY);
				var slot = new Directory.Requirement(1, Factor.POSSESSION, WebEidProvider.STRENGTH, 30, method);
				var policy = directory.publishPolicy("test.card", Map.of("login", List.of(new Directory.EvidencePath(false, List.of(slot)))), null);
				var doublePolicy = directory.publishPolicy("test.double", Map.of("login", List.of(new Directory.EvidencePath(false,
					List.of(slot, new Directory.Requirement(2, Factor.POSSESSION, WebEidProvider.STRENGTH, 30, method))))), null);
				var alice = directory.provision(policy, null, "alice-card");
				var bob = directory.provision(policy, null, "bob-card");
				var dual = directory.provision(doublePolicy, null, "dual-card");
				var defaultPolicy = directory.provision(null, null, "default-card");
				var card = cards.card(CardFixture.Profile.AUTHENTICATION);

				assertTrue(login.beginEnrollment(APP, alice, ORIGIN, BROWSER).isEmpty());
				assertThrows(IllegalArgumentException.class, () -> directory.enroll(alice, WebEidProvider.KEY, "certificate only"));
				authorizedSubject = alice;
				var enrollment = login.beginEnrollment(APP, alice, ORIGIN, BROWSER).orElseThrow();
				var enrollmentToken = card.token(enrollment);
				authorizedSubject = bob;
				assertTrue(login.completeEnrollment(APP, bob, enrollment.id(), enrollmentToken, ORIGIN, BROWSER).isEmpty());
				assertTrue(login.completeEnrollment(APP, alice, enrollment.id(), enrollmentToken, ORIGIN, BROWSER).isEmpty());
				authorizedSubject = alice;
				assertTrue(login.completeEnrollment(OTHER_APP, alice, enrollment.id(), enrollmentToken, ORIGIN, BROWSER).isEmpty());
				assertTrue(login.completeEnrollment(APP, alice, enrollment.id(), enrollmentToken, ORIGIN, OTHER_BROWSER).isEmpty());
				var credential = login.completeEnrollment(APP, alice, enrollment.id(), enrollmentToken, ORIGIN, BROWSER).orElseThrow();
				assertTrue(login.completeEnrollment(APP, alice, enrollment.id(), enrollmentToken, ORIGIN, BROWSER).isEmpty());
				assertThrows(IllegalStateException.class, () -> enroll(login, alice, cards.card(CardFixture.Profile.AUTHENTICATION)));
				var duplicate = assertThrows(IllegalStateException.class, () -> enroll(login, bob, card));
				assertNull(duplicate.getCause());
				assertEquals(0, credentials(db, bob));
				var fingerprint = java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(card.cert().getEncoded()));
				try (var connection = db.getConnection(); var sql = connection.createStatement()) {
					sql.execute("create function fixture_private_failure() returns trigger language plpgsql as $$ begin "
						+ "raise exception 'fixture forced Web eID insert failure' using detail = encode(new.fingerprint, 'hex') "
						+ "|| ' WEBEID_PRIVATE_DN_MARKER'; end $$");
					sql.execute("create trigger fixture_private_failure before insert on subject_credential_webeid "
						+ "for each row execute function fixture_private_failure()");
				}
				var failed = login.beginEnrollment(APP, bob, ORIGIN, BROWSER).orElseThrow();
				var failedToken = card.token(failed);
				var logs = java.util.logging.Logger.getLogger("");
				var capture = new java.util.ArrayList<java.util.logging.LogRecord>();
				var handler = new java.util.logging.Handler() {
					@Override public void publish(java.util.logging.LogRecord record) { capture.add(record); }
					@Override public void flush() {}
					@Override public void close() {}
				};
				logs.addHandler(handler);
				IllegalStateException failure;
				try {
					failure = assertThrows(IllegalStateException.class,
						() -> login.completeEnrollment(APP, bob, failed.id(), failedToken, ORIGIN, BROWSER));
				}
				finally {
					logs.removeHandler(handler);
				}
				assertTrue(capture.stream().anyMatch(record -> record.getMessage().equals("webeid_enrollment_completion_failed")));
				capture.stream().filter(record -> record.getLoggerName().equals(WebEidLogin.class.getName())).forEach(record -> {
					assertNull(record.getThrown());
					assertNull(record.getParameters());
				});
				assertEquals("Web eID enrollment unavailable", failure.getMessage());
				assertNull(failure.getCause());
				assertEquals(0, failure.getSuppressed().length);
				assertEquals(0, credentials(db, bob));
				try (var connection = db.getConnection(); var sql = connection.createStatement()) {
					sql.execute("drop trigger fixture_private_failure on subject_credential_webeid");
				}
				assertTrue(login.completeEnrollment(APP, bob, failed.id(), failedToken, ORIGIN, BROWSER).isEmpty());

				var dualCard = cards.card(CardFixture.Profile.AUTHENTICATION);
				enroll(login, dual, dualCard);
				var defaultCard = cards.card(CardFixture.Profile.AUTHENTICATION);
				enroll(login, defaultPolicy, defaultCard);
				var bobCard = cards.card(CardFixture.Profile.AUTHENTICATION);
				enroll(login, bob, bobCard);

				assertTrue(login.begin(APP, "alice-card", null, "https://wrong.example", BROWSER).isEmpty());
				var start = start(login, "alice-card");
				var assertion = card.token(start.challenge());
				var otherFlow = start(login, "alice-card");
				assertTrue(login.complete(APP, otherFlow.flow(), start.challenge().id(), assertion, null, ORIGIN, BROWSER).isEmpty());
				assertTrue(login.complete(OTHER_APP, start.flow(), start.challenge().id(), assertion, null, ORIGIN, BROWSER).isEmpty());
				assertTrue(login.complete(APP, start.flow(), start.challenge().id(), assertion, null, ORIGIN, OTHER_BROWSER).isEmpty());
				assertTrue(login.complete(APP, start.flow(), start.challenge().id(), assertion, null, "https://wrong.example", BROWSER).isEmpty());
				assertTrue(login.completeEnrollment(APP, alice, start.challenge().id(), assertion, ORIGIN, BROWSER).isEmpty());
				int before = cards.requests();
				var token = race(login, start, assertion);
				assertEquals(before + 1, cards.requests());
				assertTrue(complete(login, start, assertion).isEmpty());
				var identity = signin.validate(APP, token, null).orElseThrow();
				assertEquals(alice, identity.subjectId());
				assertEquals(1, identity.proofs().size());
				assertEquals(WebEidProvider.KEY, identity.proofs().getFirst().provider());
				assertFalse(identity.proofs().getFirst().federated());
				assertEquals(Factor.POSSESSION, identity.proofs().getFirst().factor());
				assertTrue(complete(login, otherFlow, assertion).isEmpty());
				denied(login, "bob-card", card);
				denied(login, "unknown-card", card);
				denied(login, "default-card", defaultCard);
				denied(login, "dual-card", dualCard);
				try (var connection = db.getConnection(); var query = connection.prepareStatement(
						"select count(*) from subject_authentication_proofs p join subject_authentications a on a.id = p.subject_authentication_id "
						+ "where a.subject_id = ? and p.verified_at is not null and a.succeeded_at is null")) {
					query.setObject(1, dual);
					try (var result = query.executeQuery()) {
						assertTrue(result.next());
						assertEquals(1, result.getInt(1));
					}
				}
				assertTrue(signin.validate(OTHER_APP, token, null).isEmpty());

				var veto = SignIn.Boundary.builder(APP.audience(), 120, 120).realms(Set.of(), true)
					.loginAdmissionFilter(context -> {
						assertEquals(alice, context.subjectId().orElseThrow());
						assertEquals(1, context.proofs().size());
						assertTrue(context.federatedIdentity().isEmpty());
						return Decision.DENY;
					}).build();
				var vetoed = login.begin(veto, "alice-card", null, ORIGIN, BROWSER).orElseThrow();
				assertTrue(login.complete(veto, vetoed.flow(), vetoed.challenge().id(), card.token(vetoed.challenge()), null, ORIGIN, BROWSER).isEmpty());

				for (var profile : CardFixture.Profile.values()) {
					if (profile != CardFixture.Profile.AUTHENTICATION) {
						var challenge = login.beginEnrollment(APP, bob, ORIGIN, BROWSER).orElseThrow();
						assertTrue(login.completeEnrollment(APP, bob, challenge.id(), cards.card(profile).token(challenge), ORIGIN, BROWSER).isEmpty(), profile.name());
					}
				}
				for (var status : CardFixture.Status.values()) {
					if (status != CardFixture.Status.GOOD) {
						cards.status(status);
						denied(login, "alice-card", card);
					}
				}
				cards.status(CardFixture.Status.GOOD);
				var wrongOrigin = start(login, "alice-card");
				assertTrue(complete(login, wrongOrigin, card.token(wrongOrigin.challenge(), URI.create("https://other.example"))).isEmpty());
				var wrongFormat = start(login, "alice-card");
				assertTrue(complete(login, wrongFormat, card.token(wrongFormat.challenge()).replace("web-eid:1.0", "web-eid:1.1")).isEmpty());
				var malformed = start(login, "alice-card");
				assertTrue(complete(login, malformed, "not a token").isEmpty());
				assertTrue(complete(login, malformed, card.token(malformed.challenge())).isEmpty());
				var expired = start(login, "alice-card");
				try (var connection = db.getConnection(); var statement = connection.prepareStatement(
						"update webeid_challenges set created_at = now() - interval '2 minutes', expires_at = now() where id = ?")) {
					statement.setObject(1, expired.challenge().id());
					assertEquals(1, statement.executeUpdate());
				}
				assertTrue(complete(login, expired, card.token(expired.challenge())).isEmpty());
				assertEquals(1, cdi.select(WebEidChallenges.class).get().expire());
				directory.revokeCredential(alice, credential);
				assertTrue(signin.validate(APP, token, null).isEmpty());
				denied(login, "alice-card", card);
				var serverLog = Files.readString(Path.of(System.getProperty("nabu.auth.test.pg.root"), "server.log"));
				assertTrue(serverLog.contains("fixture forced Web eID insert failure"));
				assertFalse(serverLog.contains("WEBEID_PRIVATE_DN_MARKER"));
				assertFalse(serverLog.toLowerCase(java.util.Locale.ROOT).contains(fingerprint));
				Files.writeString(Path.of(System.getProperty("nabu.auth.test.pg.root")).getParent().resolve("fixture-fingerprint.txt"), fingerprint);

			}
		}
	}

	private static int credentials(PGSimpleDataSource db, UUID subject) throws Exception {
		try (var connection = db.getConnection(); var query = connection.prepareStatement(
				"select count(*) from subject_credentials where subject_id = ?")) {
			query.setObject(1, subject);
			try (var result = query.executeQuery()) {
				assertTrue(result.next());
				return result.getInt(1);
			}
		}
	}

	private static Class<?> coreClock() throws ClassNotFoundException { return Class.forName("be.nabu.authn.SignInClock"); }

	private static String browser() {
		var bytes = new byte[32];
		new SecureRandom().nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	private static void enroll(WebEidLogin login, UUID subject, CardFixture.Card card) throws Exception {
		authorizedSubject = subject;
		var challenge = login.beginEnrollment(APP, subject, ORIGIN, BROWSER).orElseThrow();
		login.completeEnrollment(APP, subject, challenge.id(), card.token(challenge), ORIGIN, BROWSER).orElseThrow();
	}

	private static WebEidLogin.LoginStart start(WebEidLogin login, String user) {
		return login.begin(APP, user, null, ORIGIN, BROWSER).orElseThrow();
	}

	private static Optional<SignIn.SessionTokens> complete(WebEidLogin login, WebEidLogin.LoginStart start, String token) {
		return login.complete(APP, start.flow(), start.challenge().id(), token, null, ORIGIN, BROWSER);
	}

	private static void denied(WebEidLogin login, String user, CardFixture.Card card) throws Exception {
		var start = start(login, user);
		assertTrue(complete(login, start, card.token(start.challenge())).isEmpty(), user);
	}

	private static String race(WebEidLogin login, WebEidLogin.LoginStart start, String assertion) throws Exception {
		try (var executor = Executors.newFixedThreadPool(2)) {
			var ready = new CountDownLatch(2);
			java.util.concurrent.Callable<Optional<SignIn.SessionTokens>> complete = () -> {
				ready.countDown();
				assertTrue(ready.await(5, TimeUnit.SECONDS));
				return complete(login, start, assertion);
			};
			var first = executor.submit(complete);
			var second = executor.submit(complete);
			var results = java.util.stream.Stream.of(first.get(15, TimeUnit.SECONDS), second.get(15, TimeUnit.SECONDS))
				.flatMap(Optional::stream).toList();
			assertEquals(1, results.size());
			return results.getFirst().token();
		}
	}
	private static PGSimpleDataSource disposablePostgres() throws Exception {
		var setting = System.getProperty("nabu.auth.test.pg.root");
		assumeTrue(setting != null, "Use scripts/verify.sh to launch the run-owned database");
		var root = Path.of(setting).toRealPath();
		var instance = Files.readAllLines(root.resolve("data/postmaster.pid"));
		assertEquals(root.resolve("data"), Path.of(instance.get(1)).toRealPath());
		var pg = new PGSimpleDataSource();
		pg.setServerNames(new String[] {"127.0.0.1"});
		pg.setPortNumbers(new int[] {Integer.parseInt(instance.get(3))});
		pg.setDatabaseName("postgres");
		pg.setUser("nabu_auth_fixture");
		pg.setLogServerErrorDetail(false);
		pg.setOptions("-c log_error_verbosity=terse -c log_min_error_statement=panic -c log_parameter_max_length=0 -c log_parameter_max_length_on_error=0");
		pg.setPassword(Files.readString(root.resolve("password")).strip());
		try (var connection = pg.getConnection();
				var query = connection.createStatement();
				var guard = query.executeQuery( "select current_setting('data_directory'), current_user, (select count(*) from information_schema.tables where table_schema = 'public')")) {
			assertTrue(guard.next());
			assertEquals(root.resolve("data"), Path.of(guard.getString(1)).toRealPath());
			assertEquals("nabu_auth_fixture", guard.getString(2));
			assertEquals(0, guard.getInt(3));
		}
		var database = "webeid_" + UUID.randomUUID().toString().replace("-", "");
		try (var connection = pg.getConnection(); var query = connection.createStatement()) {
			query.executeUpdate("create database " + database);
		}
		pg.setDatabaseName(database);
		return pg;
	}

	@Dependent
	static class Beans {
		@Produces
		@RequestScoped
		EntityManager em() {
			return (EntityManager) java.lang.reflect.Proxy.newProxyInstance(EntityManager.class.getClassLoader(),
				new Class<?>[] {EntityManager.class}, (proxy, method, args) -> java.lang.invoke.MethodHandles.publicLookup()
					.unreflect(method).bindTo(EM.get()).invokeWithArguments(args == null ? new Object[0] : args));
		}

		@Produces
		WebEidProvider.Configuration webEidConfiguration() { return configuration; }

		@Produces
		WebEidEnrollmentAuthorizer webEidEnrollmentAuthorizer() {
			return (audience, subject) -> subject.equals(authorizedSubject);
		}
	}

	@Interceptor
	@Priority(Interceptor.Priority.APPLICATION)
	@Transactional(Transactional.TxType.REQUIRES_NEW)
	static class LocalTransaction {
		@Inject
		private Instance<RequestContextController> requestControllers;

		@AroundInvoke
		Object transact(InvocationContext invocation) throws Exception {
			try (var controller = requestControllers.getHandle(); var em = factory.createEntityManager()) {
				var requests = controller.get();
				var tx = em.getTransaction();
				tx.begin();
				var previous = EM.get();
				EM.set(em);
				boolean activated = requests.activate();
				try {
					var result = invocation.proceed();
					tx.commit();
					return result;
				}
				finally {
					if (tx.isActive()) {
						tx.rollback();
					}
					if (activated) {
						requests.deactivate();
					}
					EM.set(previous);
				}
			}
		}
	}
}
