package be.nabu.authn.webeid;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import org.bouncycastle.cert.ocsp.OCSPReqBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import static org.junit.jupiter.api.Assertions.*;

class BoundedOcspClientTest {
	@Test
	@Timeout(20)
	void capsStreamingDataAndTimesTheEntireExchange() throws Exception {
		var release = new CountDownLatch(1);
		var visits = new AtomicInteger();
		var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		var workers = Executors.newVirtualThreadPerTaskExecutor();
		server.setExecutor(workers);
		server.createContext("/", exchange -> {
			try (exchange) {
				visits.incrementAndGet();
				var path = exchange.getRequestURI().getPath();
				if (path.equals("/redirect")) {
					exchange.getResponseHeaders().set("Location", "/not-approved");
					exchange.sendResponseHeaders(302, -1);
					return;
				}
				if (path.equals("/headers")) {
					release.await(12, TimeUnit.SECONDS);
					return;
				}
				exchange.getResponseHeaders().set("Content-Type", path.equals("/type") ? "text/plain" : "application/ocsp-response");
				if (path.equals("/encoding")) {
					exchange.getResponseHeaders().set("Content-Encoding", "gzip");
				}
				exchange.sendResponseHeaders(200, path.equals("/declared") ? BoundedOcspClient.MAX_BYTES + 1 : 0);
				if (path.equals("/stream")) {
					var chunk = new byte[1024];
					for (int i = 0; i < BoundedOcspClient.MAX_BYTES / chunk.length + 1; i++) {
						exchange.getResponseBody().write(chunk);
						exchange.getResponseBody().flush();
					}
				}
				if (path.equals("/body")) {
					exchange.getResponseBody().write(1);
					exchange.getResponseBody().flush();
				}
				// No EOF: oversize/bad headers must reject before this latch is released.
				release.await(12, TimeUnit.SECONDS);
			}
			catch (IOException exception) {
				System.getLogger(getClass().getName()).log(System.Logger.Level.DEBUG, "fixture_peer_disconnected");
			}
			catch (InterruptedException exception) {
				Thread.currentThread().interrupt();
				System.getLogger(getClass().getName()).log(System.Logger.Level.DEBUG, "fixture_worker_interrupted");
			}
		});
		server.start();
		try {
			var base = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
			var request = new OCSPReqBuilder().build();
			for (var path : new String[] {"/declared", "/stream", "/redirect", "/type", "/encoding", "/headers", "/body"}) {
				var uri = base.resolve(path);
				var client = new BoundedOcspClient(uri);
				long start = System.nanoTime();
				assertThrows(IOException.class, () -> client.request(uri, request));
				long elapsed = Duration.ofNanos(System.nanoTime() - start).toMillis();
				System.out.printf("OCSP %s rejected after %d ms%n", path, elapsed);
				boolean stall = path.equals("/headers") || path.equals("/body");
				assertTrue(stall ? elapsed >= 2500 && elapsed < 4500 : elapsed < 2500, path + " took " + elapsed + " ms");
			}
			var approved = base.resolve("/body");
			assertThrows(IOException.class, () -> new BoundedOcspClient(approved).request(base.resolve("/not-approved"), request));
			assertEquals(7, visits.get());
		}
		finally {
			release.countDown();
			server.stop(0);
			workers.close();
		}
	}
}
