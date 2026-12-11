package be.nabu.authn.webeid.fixture;

import be.nabu.authn.AuthMigrations;
import be.nabu.authn.Catalog;
import be.nabu.authn.SignIn;
import be.nabu.authn.quarkus.RestPolicy;
import be.nabu.authn.rest.ActiveCredentials;
import be.nabu.authn.rest.PolicyRule;
import be.nabu.authn.rest.PolicyRuleFilter;
import be.nabu.authn.rest.TokenTransport;
import io.quarkus.runtime.StartupEvent;
import io.quarkus.security.Authenticated;
import io.smallrye.common.annotation.Blocking;
import jakarta.annotation.security.RolesAllowed;
import jakarta.enterprise.context.Dependent;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.SecurityContext;
import java.net.URI;
import java.nio.file.Files;
import java.util.Set;
import javax.sql.DataSource;

/** Test-only packaged host. No provider or resource code from this fixture ships in the authentication library. */
public class FixtureHost {
	static final URI ORIGIN = URI.create("https://fixture.example");
	static final TokenTransport WEB = new TokenTransport(ORIGIN);
	static final SignIn.Boundary APP = SignIn.Boundary.builder("fixture.webeid", 120, 120).realms(Set.of(), true)
		.loginAdmissionFilter(context -> context.proofs().size() == 1 && context.federatedIdentity().isEmpty()
			? be.nabu.authn.api.LoginAdmissionFilter.Decision.ALLOW : be.nabu.authn.api.LoginAdmissionFilter.Decision.DENY).build();

	@Dependent
	public static class Host {
		@Produces SignIn.Boundary boundary() { return APP; }
		@Produces RestPolicy policy() { return new RestPolicy(Set.of()); }
		@Produces ActiveCredentials cookies() { return WEB.credentials(); }

		void migrate(@Observes @jakarta.annotation.Priority(100) StartupEvent event, DataSource db, Catalog catalog) throws Exception {
			var directory = java.nio.file.Path.of(System.getProperty("fixture.pg.root")).toRealPath();
			try (var connection = db.getConnection(); var query = connection.createStatement(); var row = query.executeQuery(
					"select current_setting('data_directory'), current_user, current_database(), "
					+ "(select count(*) from information_schema.tables where table_schema='public')")) {
				if (!Files.isRegularFile(directory.resolve("password")) || !row.next()
						|| !directory.resolve("data").equals(java.nio.file.Path.of(row.getString(1)).toRealPath())
						|| !"nabu_auth_fixture".equals(row.getString(2)) || !row.getString(3).matches("webeid_[a-z]+") || row.getInt(4) != 0) {
					throw new IllegalStateException("Not the disposable fixture database");
				}
			}
			var migrations = AuthMigrations.configure(db, "public");
			migrations.migrate();
			migrations.validate();
			catalog.reconcile();
		}
	}

	@Blocking
	@Path("/api/fixture")
	public static class Guard {
		@GET @Path("ready") public String ready() { return "fixture-ready"; }

		@GET @Path("guarded") @Authenticated @PolicyRule("fixture-read")
		public String guarded(@Context ContainerRequestContext request, @Context SecurityContext context) {
			var identity = PolicyRuleFilter.identity(request).orElseThrow();
			if (!identity.subjectId().toString().equals(context.getUserPrincipal().getName()) || identity.proofs().size() != 1) {
				throw new IllegalStateException("Policy and identity bridge disagreed");
			}
			return "one-local-proof";
		}

		@GET @Path("role") @RolesAllowed("fixture-admin")
		public String role() { throw new IllegalStateException("Unexpected role"); }
	}
}
