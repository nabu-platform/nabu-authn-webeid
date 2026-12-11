package be.nabu.authn.webeid;

import com.sun.net.httpserver.HttpServer;
import eu.webeid.security.exceptions.UserCertificateOCSPCheckFailedException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.OCSPException;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPReqBuilder;
import org.bouncycastle.cert.ocsp.OCSPResp;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import static org.junit.jupiter.api.Assertions.*;

class OcspCallerDeadlineTest {
	private static final System.Logger LOG = System.getLogger(OcspCallerDeadlineTest.class.getName());

	@Test
	@Timeout(15)
	void preparationHoldsBoundedSlotsEvenAfterCallersTimeOut() throws Exception {
		int slots = BoundedOcspClient.MAX_IN_FLIGHT;
		var entered = new CountDownLatch(slots);
		var cancelled = new CountDownLatch(slots);
		var release = new CountDownLatch(1);
		var finished = new CountDownLatch(slots);
		var encodings = new AtomicInteger();
		var encoded = new OCSPReqBuilder().build().getEncoded();
		var request = new OCSPReq(encoded) {
			@Override public byte[] getEncoded() {
				encodings.incrementAndGet();
				entered.countDown();
				awaitRelease(release, cancelled);
				finished.countDown();
				return encoded;
			}
		};
		// Port zero is never contacted: all four encodings return only after their deadline.
		var uri = URI.create("http://127.0.0.1:0/ocsp");
		var client = new BoundedOcspClient(uri);
		try (var callers = Executors.newFixedThreadPool(slots)) {
			try {
				var calls = new ArrayList<java.util.concurrent.Future<?>>();
				for (int i = 0; i < slots; i++) {
					calls.add(callers.submit(() -> assertDeadline("request preparation", client, uri, request)));
				}
				assertTrue(entered.await(2, TimeUnit.SECONDS));
				assertSaturated(client, uri, request);
				for (var call : calls) {
					call.get(5, TimeUnit.SECONDS);
				}
				assertTrue(cancelled.await(2, TimeUnit.SECONDS));
				assertSaturated(client, uri, request);
				assertEquals(slots, encodings.get());
			}
			finally {
				release.countDown();
			}
			assertTrue(finished.await(2, TimeUnit.SECONDS));
		}
	}

	@Test
	@Timeout(15)
	void defaultProxySelectionAndResponseParsingCannotExtendCallerWait() throws Exception {
		var releaseProxy = new CountDownLatch(1);
		var releaseParser = new CountDownLatch(1);
		var proxyEntered = new CountDownLatch(1);
		var proxyCancelled = new CountDownLatch(1);
		var parserEntered = new CountDownLatch(1);
		var parserCancelled = new CountDownLatch(1);
		var parserFinished = new CountDownLatch(1);
		var visits = new AtomicInteger();
		var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		var wire = new OCSPRespBuilder().build(OCSPRespBuilder.TRY_LATER, null).getEncoded();
		server.createContext("/", exchange -> {
			try (exchange) {
				visits.incrementAndGet();
				exchange.getResponseHeaders().set("Content-Type", "application/ocsp-response");
				exchange.sendResponseHeaders(200, wire.length);
				exchange.getResponseBody().write(wire);
			}
		});
		server.start();
		var original = ProxySelector.getDefault();
		var address = new InetSocketAddress("127.0.0.1", server.getAddress().getPort());
		var slow = URI.create("http://127.0.0.1:0/slow-proxy");
		var fast = URI.create("http://127.0.0.1:0/fast-proxy");
		var request = new OCSPReqBuilder().build();
		try {
			ProxySelector.setDefault(new ProxySelector() {
				@Override public List<Proxy> select(URI uri) {
					if (slow.equals(uri)) {
						proxyEntered.countDown();
						awaitRelease(releaseProxy, proxyCancelled);
						throw new IllegalStateException("Fixture proxy policy denied request");
					}
					return List.of(new Proxy(Proxy.Type.HTTP, address));
				}

				@Override public void connectFailed(URI uri, SocketAddress endpoint, IOException error) {
					LOG.log(System.Logger.Level.DEBUG, "fixture_proxy_connect_failed");
				}
			});
			assertDeadline("synchronous default proxy selection", new BoundedOcspClient(slow), slow, request);
			assertEquals(0, proxyEntered.getCount());
			assertTrue(proxyCancelled.await(2, TimeUnit.SECONDS));
			assertEquals(0, visits.get());
			releaseProxy.countDown();

			// The origin has no listener. This success requires the configured loopback proxy.
			assertEquals(OCSPRespBuilder.TRY_LATER, new BoundedOcspClient(fast).request(fast, request).getStatus());
			var client = HttpClient.newBuilder().connectTimeout(BoundedOcspClient.TIMEOUT).followRedirects(HttpClient.Redirect.NEVER).build();
			var delayedParser = new BoundedOcspClient(fast, client, body -> {
				parserEntered.countDown();
				awaitRelease(releaseParser, parserCancelled);
				var parsed = new OCSPResp(body);
				parserFinished.countDown();
				return parsed;
			});
			assertDeadline("response parsing", delayedParser, fast, request);
			assertEquals(0, parserEntered.getCount());
			assertTrue(parserCancelled.await(2, TimeUnit.SECONDS));
			assertEquals(1, parserFinished.getCount());
			releaseParser.countDown();
			assertTrue(parserFinished.await(2, TimeUnit.SECONDS));
			assertEquals(2, visits.get());
		}
		finally {
			ProxySelector.setDefault(original);
			releaseProxy.countDown();
			releaseParser.countDown();
			server.stop(0);
		}
	}

	@Test
	@Timeout(15)
	void signedSuccessfulResponseIsDecodedOnceWithinCallerBudget() throws Exception {
		var release = new CountDownLatch(1);
		var cancelled = new CountDownLatch(1);
		var decoded = new CountDownLatch(1);
		var delay = new AtomicBoolean(true);
		var decodes = new AtomicInteger();
		var caller = Thread.currentThread();
		try (var cards = new CardFixture()) {
			var card = cards.card(CardFixture.Profile.AUTHENTICATION);
			var challenge = new WebEidLogin.Challenge(java.util.UUID.randomUUID(), "fixture-embedded-ocsp-nonce", java.time.Instant.now().plusSeconds(60));
			var http = HttpClient.newBuilder().connectTimeout(BoundedOcspClient.TIMEOUT).followRedirects(HttpClient.Redirect.NEVER).build();
			var client = new BoundedOcspClient(cards.responderUri(), http, body -> new OCSPResp(body) {
				@Override public Object getResponseObject() throws OCSPException {
					assertNotSame(caller, Thread.currentThread(), "Embedded decode must not run on the validator caller");
					assertEquals(OCSPResp.SUCCESSFUL, getStatus());
					decodes.incrementAndGet();
					boolean delayed = delay.get();
					if (delayed) {
						awaitRelease(release, cancelled);
					}
					var basic = assertInstanceOf(BasicOCSPResp.class, super.getResponseObject());
					if (delayed) {
						decoded.countDown();
					}
					return basic;
				}
			});
			var waitMillis = new AtomicLong();
			var validator = cards.validator((uri, request) -> {
				long start = System.nanoTime();
				try {
					return client.request(uri, request);
				}
				finally {
					waitMillis.set(Duration.ofNanos(System.nanoTime() - start).toMillis());
				}
			});
			var token = validator.parse(card.token(challenge));
			try {
				long start = System.nanoTime();
				var failure = assertThrows(UserCertificateOCSPCheckFailedException.class, () -> validator.validate(token, challenge.nonce()));
				long totalMillis = Duration.ofNanos(System.nanoTime() - start).toMillis();
				assertEquals("OCSP deadline exceeded", failure.getCause().getMessage());
				long millis = waitMillis.get();
				System.out.printf("Signed SUCCESSFUL embedded decode: OCSP caller rejected after %d ms (validator total %d ms)%n", millis, totalMillis);
				assertTrue(millis >= 2750 && millis < 4250, "OCSP wait took " + millis + " ms");
				assertTrue(cancelled.await(2, TimeUnit.SECONDS));
				assertEquals(1, decodes.get());
				assertEquals(1, decoded.getCount());
			}
			finally {
				release.countDown();
			}
			assertTrue(decoded.await(2, TimeUnit.SECONDS));
			delay.set(false);
			assertEquals(card.cert(), validator.validate(token, challenge.nonce()));
			assertEquals(2, decodes.get(), "One embedded decode per wire response, no re-decode during validation");
			assertEquals(2, cards.requests());
		}
	}

	private static void assertDeadline(String phase, BoundedOcspClient client, URI uri, OCSPReq request) {
		long start = System.nanoTime();
		assertEquals("OCSP deadline exceeded", assertThrows(IOException.class, () -> client.request(uri, request)).getMessage());
		long millis = Duration.ofNanos(System.nanoTime() - start).toMillis();
		System.out.printf("OCSP %s caller rejected after %d ms%n", phase, millis);
		assertTrue(millis >= 2750 && millis < 4250, phase + " took " + millis + " ms");
	}

	private static void assertSaturated(BoundedOcspClient client, URI uri, OCSPReq request) {
		long start = System.nanoTime();
		assertEquals("OCSP capacity exhausted", assertThrows(IOException.class, () -> client.request(uri, request)).getMessage());
		long millis = Duration.ofNanos(System.nanoTime() - start).toMillis();
		System.out.printf("OCSP saturation rejected after %d ms%n", millis);
		assertTrue(millis < 1000);
	}

	private static void awaitRelease(CountDownLatch release, CountDownLatch cancelled) {
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
		boolean interrupted = false;
		try {
			while (true) {
				try {
					assertTrue(release.await(deadline - System.nanoTime(), TimeUnit.NANOSECONDS));
					return;
				}
				catch (InterruptedException exception) {
					LOG.log(System.Logger.Level.DEBUG, "fixture_ocsp_cancel_observed");
					cancelled.countDown();
					interrupted = true;
				}
			}
		}
		finally {
			if (interrupted) {
				Thread.currentThread().interrupt();
			}
		}
	}
}
