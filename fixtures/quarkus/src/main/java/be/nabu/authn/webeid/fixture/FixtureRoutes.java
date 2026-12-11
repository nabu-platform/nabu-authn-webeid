package be.nabu.authn.webeid.fixture;

import be.nabu.authn.AttemptLimiter.Decision;
import be.nabu.authn.SignIn;
import be.nabu.authn.webeid.WebEidLogin;
import be.nabu.authn.rest.ActiveCredentials;
import be.nabu.authn.rest.PolicyRuleFilter;
import io.quarkus.arc.properties.IfBuildProperty;
import io.smallrye.common.annotation.Blocking;
import io.vertx.core.http.HttpServerRequest;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.transaction.Status;
import jakarta.transaction.TransactionSynchronizationRegistry;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import java.io.StringReader;
import java.net.InetAddress;
import java.util.UUID;

@Blocking
@Path("/api/fixture/webeid")
@IfBuildProperty(name = "fixture.webeid.enabled", stringValue = "true")
public class FixtureRoutes {
	private static final ActiveCredentials BROWSER = ActiveCredentials.cookie(FixtureHost.ORIGIN, "__Host-fixture-browser");
	@Inject private SignIn signIn;
	@Inject private WebEidLogin login;
	@Inject private FixtureWiring fixture;
	@Inject private TransactionSynchronizationRegistry transactions;
	@Context private HttpServerRequest request;
	@Context private HttpHeaders headers;

	@GET @Path("ocsp-count")
	public int requests() { return fixture.requests(); }

	@POST @Path("start") @Consumes("application/json")
	public Response start(String json) { return proof(true, json); }

	@POST @Path("complete") @Consumes("application/json")
	public Response complete(String json) { return proof(false, json); }

	private Response proof(boolean start, String json) {
		if (io.vertx.core.Context.isOnEventLoopThread() || transactions.getTransactionStatus() != Status.STATUS_NO_TRANSACTION) {
			return reply(503, "fixture_dispatch_error");
		}
		var allHeaders = headers.getRequestHeaders();
		var denied = BROWSER.rejectUnsafe(allHeaders);
		if (denied != null) {
			return denied;
		}
		var binding = fixture.binding(BROWSER.read(allHeaders));
		if (binding == null) {
			return reply(401, "rejected");
		}
		try {
			// Use only the actual loopback peer, never forwarding headers.
			if (!"127.0.0.1".equals(request.remoteAddress().hostAddress())) {
				return reply(403, "rejected");
			}
			if (signIn.allowHttpRequest(start, InetAddress.getLoopbackAddress()) != Decision.ALLOWED) {
				return reply(429, "rate_limited");
			}
			var origin = PolicyRuleFilter.single(allHeaders, "Origin");
			JsonObject body;
			try (var reader = Json.createReader(new StringReader(json))) {
				body = reader.readObject();
			}
			if (start) {
				return login.begin(FixtureHost.APP, body.getString("identifier"), null, origin, binding).map(result ->
					Response.ok(Json.createObjectBuilder().add("flow", result.flow()).add("id", result.challenge().id().toString())
						.add("nonce", result.challenge().nonce()).build().toString()).type("application/json").header("Cache-Control", "no-store").build())
					.orElseGet(() -> reply(401, "rejected"));
			}
			return login.complete(FixtureHost.APP, body.getString("flow"), UUID.fromString(body.getString("id")),
				body.getJsonObject("authToken").toString(), null, origin, binding)
				.map(tokens -> FixtureHost.WEB.authenticated(tokens, FixtureHost.APP).build()).orElseGet(() -> reply(401, "rejected"));
		}
		catch (jakarta.json.JsonException | IllegalArgumentException | NullPointerException | ClassCastException exception) {
			System.getLogger(getClass().getName()).log(System.Logger.Level.DEBUG, "fixture_bad_request");
			return reply(400, "bad_request");
		}
		catch (RuntimeException exception) {
			System.getLogger(getClass().getName()).log(System.Logger.Level.WARNING, "fixture_auth_unavailable");
			return reply(503, "unavailable");
		}
	}

	private static Response reply(int status, String code) {
		return Response.status(status).header("Cache-Control", "no-store").type("application/json")
			.entity(Json.createObjectBuilder().add("status", code).build().toString()).build();
	}
}
