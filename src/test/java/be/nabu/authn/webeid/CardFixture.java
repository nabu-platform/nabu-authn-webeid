package be.nabu.authn.webeid;

import com.sun.net.httpserver.HttpServer;
import eu.webeid.security.validator.AuthTokenValidator;
import eu.webeid.security.validator.AuthTokenValidatorBuilder;
import eu.webeid.security.validator.ocsp.OcspClient;
import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.cert.jcajce.*;
import org.bouncycastle.cert.ocsp.*;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

final class CardFixture implements AutoCloseable {
	static final String POLICY = "1.3.6.1.4.1.55555.1";
	static final URI ORIGIN = URI.create("https://fixture.example");
	private static final X500Name ROOT = new X500Name("CN=Fixture Root");
	private static final X500Name ISSUER = new X500Name("CN=Fixture Issuer");
	private static final X500Name OTHER_ISSUER = new X500Name("CN=Other Fixture Issuer");
	private final AtomicInteger serial = new AtomicInteger(1);
	private final HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
	private final KeyPair root = keys();
	private final KeyPair issuerKey = keys();
	private final KeyPair otherIssuer = keys();
	private final KeyPair responderKey = keys();
	private final X509Certificate responder = certificate(new X500Name("CN=Fixture Responder"), responderKey, ISSUER, issuerKey,
		false, KeyUsage.digitalSignature, KeyPurposeId.id_kp_OCSPSigning, null, null, false);
	private final AtomicReference<Status> status = new AtomicReference<>(Status.GOOD);
	private final AtomicInteger requests = new AtomicInteger();
	private final URI url = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/ocsp");
	private final X509Certificate issuer = certificate(ISSUER, issuerKey, ROOT, root, true, KeyUsage.keyCertSign, null, null, null, false);

	CardFixture() throws Exception {
		server.createContext("/ocsp", exchange -> {
			try (exchange) {
				requests.incrementAndGet();
				var state = status.get();
				if (state == Status.UNAVAILABLE) {
					exchange.sendResponseHeaders(503, -1);
					return;
				}
				if (state == Status.OVERSIZED) {
					exchange.getResponseHeaders().set("Content-Type", "application/ocsp-response");
					exchange.sendResponseHeaders(200, 0);
					exchange.getResponseBody().write(new byte[BoundedOcspClient.MAX_BYTES + 1]);
					return;
				}
				var request = new OCSPReq(exchange.getRequestBody().readAllBytes());
				var certificate = new JcaX509CertificateHolder(responder);
				var builder = new BasicOCSPRespBuilder(new RespID(certificate.getSubject()));
				if (state != Status.NO_NONCE) {
					builder.setResponseExtensions(new Extensions(request.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce)));
				}
				var now = Instant.now();
				CertificateStatus result = switch (state) {
					case REVOKED -> new RevokedStatus(Date.from(now.minusSeconds(30)), 0);
					case UNKNOWN -> new UnknownStatus();
					default -> CertificateStatus.GOOD;
				};
				var update = state == Status.STALE ? now.minusSeconds(600) : now.minusSeconds(1);
				builder.addResponse(request.getRequestList()[0].getCertID(), result, Date.from(update), Date.from(now.plusSeconds(60)), null);
				var signed = builder.build(new JcaContentSignerBuilder("SHA256withRSA").build((state == Status.BAD_SIGNATURE ? otherIssuer : responderKey).getPrivate()),
					new org.bouncycastle.cert.X509CertificateHolder[] {certificate}, Date.from(now));
				var body = new OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, signed).getEncoded();
				exchange.getResponseHeaders().set("Content-Type", "application/ocsp-response");
				exchange.sendResponseHeaders(200, body.length);
				exchange.getResponseBody().write(body);
			}
			catch (Exception exception) {
				System.getLogger(CardFixture.class.getName()).log(System.Logger.Level.ERROR, "Fixture OCSP response failed", exception);
				throw new IOException(exception);
			}
		});
		server.start();
	}

	enum Status { GOOD, REVOKED, UNKNOWN, UNAVAILABLE, NO_NONCE, STALE, BAD_SIGNATURE, OVERSIZED }
	enum Profile { AUTHENTICATION, WRONG_ISSUER, SIGNING, NO_EKU, NO_POLICY, WRONG_AIA, EXPIRED }

	void status(Status value) { status.set(value); }
	int requests() { return requests.get(); }
	WebEidProvider.Configuration configuration() throws Exception { return new WebEidProvider.Configuration(ORIGIN, issuer, url, POLICY); }

	URI responderUri() { return url; }

	AuthTokenValidator validator(OcspClient client) throws Exception {
		return new AuthTokenValidatorBuilder().withSiteOrigin(ORIGIN)
			.withTrustedCertificateAuthorities(issuer).withOcspClient(client).build();
	}

	Card card(Profile profile) throws Exception {
		var pair = keys();
		var usage = profile == Profile.SIGNING ? KeyUsage.nonRepudiation : KeyUsage.digitalSignature;
		var eku = profile == Profile.NO_EKU || profile == Profile.SIGNING ? null : KeyPurposeId.id_kp_clientAuth;
		var policy = profile == Profile.NO_POLICY ? null : POLICY;
		var aia = profile == Profile.WRONG_AIA ? url.resolve("/not-approved") : url;
		var cert = certificate(new X500Name("CN=WEBEID_PRIVATE_DN_MARKER,SERIALNUMBER=fixture-only"), pair,
			profile == Profile.WRONG_ISSUER ? OTHER_ISSUER : ISSUER, profile == Profile.WRONG_ISSUER ? otherIssuer : issuerKey,
			false, usage, eku, policy, aia, profile == Profile.EXPIRED);
		return new Card(pair, cert);
	}

	private X509Certificate certificate(X500Name subject, KeyPair pair, X500Name signedBy, KeyPair signer,
			boolean ca, int usage, KeyPurposeId eku, String policy, URI aia, boolean expired) throws Exception {
		var now = Instant.now();
		var builder = new JcaX509v3CertificateBuilder(signedBy, BigInteger.valueOf(serial.getAndIncrement()),
			Date.from(now.minusSeconds(3600)), Date.from(now.plusSeconds(expired ? -60 : 3600)), subject, pair.getPublic());
		builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
		builder.addExtension(Extension.keyUsage, true, new KeyUsage(usage));
		if (eku != null) {
			builder.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(eku));
		}
		if (policy != null) {
			builder.addExtension(Extension.certificatePolicies, false,
				new CertificatePolicies(new PolicyInformation(new org.bouncycastle.asn1.ASN1ObjectIdentifier(policy))));
		}
		if (aia != null) {
			builder.addExtension(Extension.authorityInfoAccess, false, new AuthorityInformationAccess(AccessDescription.id_ad_ocsp,
				new GeneralName(GeneralName.uniformResourceIdentifier, aia.toString())));
		}
		return new JcaX509CertificateConverter().getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(signer.getPrivate())));
	}

	private static KeyPair keys() throws Exception {
		var generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		return generator.generateKeyPair();
	}

	@Override public void close() { server.stop(0); }

	record Card(KeyPair key, X509Certificate cert) {
		String token(WebEidLogin.Challenge challenge) throws Exception { return token(challenge, ORIGIN); }

		String token(WebEidLogin.Challenge challenge, URI origin) throws Exception {
			var hash = MessageDigest.getInstance("SHA-256");
			var signature = Signature.getInstance("SHA256withRSA");
			signature.initSign(key.getPrivate());
			signature.update(hash.digest(origin.toString().getBytes(StandardCharsets.US_ASCII)));
			signature.update(hash.digest(challenge.nonce().getBytes(StandardCharsets.US_ASCII)));
			var base64 = Base64.getEncoder();
			return "{\"format\":\"web-eid:1.0\",\"algorithm\":\"RS256\",\"unverifiedCertificate\":\""
				+ base64.encodeToString(cert.getEncoded()) + "\",\"signature\":\"" + base64.encodeToString(signature.sign()) + "\"}";
		}
	}
}
