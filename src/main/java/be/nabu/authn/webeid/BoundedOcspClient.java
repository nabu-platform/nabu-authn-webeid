package be.nabu.authn.webeid;

import eu.webeid.security.validator.ocsp.OcspClient;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.OCSPException;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPResp;

final class BoundedOcspClient implements OcspClient {
	static final int MAX_BYTES = 16 * 1024;
	static final Duration TIMEOUT = Duration.ofSeconds(3);
	private static final String RESPONSE_TYPE = "application/ocsp-response";
	private static final System.Logger LOG = System.getLogger(BoundedOcspClient.class.getName());
	static final int MAX_IN_FLIGHT = 4;
	// Share the no-queue bulkhead across configurations. An uninterruptible task occupies its slot until it exits.
	private static final ThreadPoolExecutor WORKERS = new ThreadPoolExecutor(MAX_IN_FLIGHT, MAX_IN_FLIGHT, 30, TimeUnit.SECONDS,
		new SynchronousQueue<>(), Thread.ofPlatform().daemon().inheritInheritableThreadLocals(false).name("webeid-ocsp-", 0).factory());

	static {
		WORKERS.allowCoreThreadTimeOut(true);
	}

	private final URI responder;
	private final HttpClient client;
	private final ResponseParser parser;

	BoundedOcspClient(URI responder) {
		this(responder, HttpClient.newBuilder().connectTimeout(TIMEOUT).followRedirects(HttpClient.Redirect.NEVER).build(), OCSPResp::new);
	}

	BoundedOcspClient(URI responder, HttpClient client, ResponseParser parser) {
		this.responder = responder;
		this.client = client;
		this.parser = parser;
	}

	@FunctionalInterface
	interface ResponseParser {
		OCSPResp parse(byte[] body) throws IOException;
	}

	@Override
	public OCSPResp request(URI uri, OCSPReq request) throws IOException {
		long deadline = System.nanoTime() + TIMEOUT.toNanos();
		if (!responder.toString().equals(uri.toString())) {
			throw new IOException("Unapproved OCSP endpoint");
		}
		Future<OCSPResp> task;
		try {
			task = WORKERS.submit(() -> exchange(request, deadline));
		}
		catch (RejectedExecutionException exception) {
			LOG.log(System.Logger.Level.DEBUG, "webeid_ocsp_saturated");
			throw new IOException("OCSP capacity exhausted");
		}
		try {
			var response = task.get(remaining(deadline), TimeUnit.NANOSECONDS);
			remaining(deadline);
			return response;
		}
		catch (TimeoutException exception) {
			LOG.log(System.Logger.Level.DEBUG, "webeid_ocsp_deadline");
			throw new IOException("OCSP deadline exceeded");
		}
		catch (InterruptedException exception) {
			Thread.currentThread().interrupt();
			LOG.log(System.Logger.Level.DEBUG, "webeid_ocsp_interrupted");
			throw new IOException("OCSP interrupted");
		}
		catch (ExecutionException exception) {
			if (exception.getCause() instanceof TimeoutException || exception.getCause() instanceof java.net.http.HttpTimeoutException) {
				LOG.log(System.Logger.Level.DEBUG, "webeid_ocsp_deadline");
				throw new IOException("OCSP deadline exceeded");
			}
			LOG.log(System.Logger.Level.DEBUG, "webeid_ocsp_response_failed");
			throw new IOException("OCSP response rejected");
		}
		finally {
			task.cancel(true);
		}
	}

	private OCSPResp exchange(OCSPReq request, long deadline) throws IOException, InterruptedException, TimeoutException, OCSPException {
		remaining(deadline);
		var encoded = request.getEncoded();
		var body = client.send(HttpRequest.newBuilder(responder).timeout(Duration.ofNanos(remaining(deadline)))
			.header("Content-Type", "application/ocsp-request").header("Accept", RESPONSE_TYPE)
			.POST(HttpRequest.BodyPublishers.ofByteArray(encoded)).build(), headers -> {
				var type = headers.headers().allValues("Content-Type");
				var length = headers.headers().firstValueAsLong("Content-Length");
				boolean accepted = headers.statusCode() == 200 && type.size() == 1 && RESPONSE_TYPE.equalsIgnoreCase(type.getFirst())
					&& headers.headers().firstValue("Content-Encoding").isEmpty()
					&& (length.isEmpty() || (length.getAsLong() > 0 && length.getAsLong() <= MAX_BYTES));
				return new CappedBody(accepted);
			}).body();
		remaining(deadline);
		var response = parser.parse(body);
		if (response.getStatus() != OCSPResp.SUCCESSFUL) {
			return response;
		}
		remaining(deadline);
		if (!(response.getResponseObject() instanceof BasicOCSPResp basic)) {
			throw new IOException("Missing or unsupported Basic OCSP response");
		}
		return new DecodedResponse(response, basic);
	}

	private static long remaining(long deadline) throws TimeoutException {
		long nanos = deadline - System.nanoTime();
		if (nanos <= 0) {
			throw new TimeoutException();
		}
		return nanos;
	}

	// BC lazily decodes the embedded response on each getter call. The validator must see the worker's decoded object.
	private static final class DecodedResponse extends OCSPResp {
		private final BasicOCSPResp basic;

		private DecodedResponse(OCSPResp envelope, BasicOCSPResp basic) {
			super(envelope.toASN1Structure());
			this.basic = basic;
		}

		@Override public BasicOCSPResp getResponseObject() { return basic; }
	}

	private static final class CappedBody implements HttpResponse.BodySubscriber<byte[]> {
		private final HttpResponse.BodySubscriber<byte[]> body = HttpResponse.BodySubscribers.ofByteArray();
		private final boolean accepted;
		private Flow.Subscription subscription;
		private int remaining = MAX_BYTES;
		private boolean rejected;

		private CappedBody(boolean accepted) { this.accepted = accepted; }

		@Override public CompletionStage<byte[]> getBody() { return body.getBody(); }

		@Override
		public void onSubscribe(Flow.Subscription subscription) {
			this.subscription = subscription;
			if (accepted) {
				body.onSubscribe(subscription);
			}
			else {
				reject();
			}
		}

		@Override
		public void onNext(List<ByteBuffer> buffers) {
			if (rejected) {
				return;
			}
			for (var buffer : buffers) {
				if (buffer.remaining() > remaining) {
					reject();
					return;
				}
				remaining -= buffer.remaining();
			}
			body.onNext(buffers);
		}

		@Override public void onError(Throwable error) { if (!rejected) body.onError(error); }
		@Override public void onComplete() { if (!rejected) body.onComplete(); }

		private void reject() {
			rejected = true;
			body.onError(new IOException("OCSP response exceeds policy"));
			subscription.cancel();
		}
	}
}
