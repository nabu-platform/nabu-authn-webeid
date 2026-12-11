package be.nabu.authn.webeid.persistence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

import be.nabu.authn.persistence.Row;

@Entity(name = "WebEidChallenge")
@Table(name = "webeid_challenges")
public class WebEidChallenge extends Row {
	@Column(name = "expires_at", nullable = false)
	private Instant expiresAt;
	@Column(nullable = false)
	private String audience;
	@Column(name = "browser_digest", nullable = false)
	private byte[] browserDigest;
	@Column(nullable = false)
	private String nonce;
	@Column(name = "flow_digest")
	private byte[] flowDigest;
	@Column(name = "subject_id")
	private UUID subjectId;

	protected WebEidChallenge() {}

	public WebEidChallenge(Instant now, Instant expiresAt, String audience, byte[] browserDigest, String nonce,
			byte[] flowDigest, UUID subjectId) {
		setCreatedAt(now);
		this.expiresAt = expiresAt;
		this.audience = audience;
		this.browserDigest = browserDigest.clone();
		this.nonce = nonce;
		this.flowDigest = flowDigest == null ? null : flowDigest.clone();
		this.subjectId = subjectId;
	}

	public Instant getExpiresAt() { return expiresAt; }
	public String getNonce() { return nonce; }
	public UUID getSubjectId() { return subjectId; }

	public boolean matches(Instant now, String audience, byte[] browserDigest, byte[] flowDigest, UUID subjectId) {
		return !now.isBefore(getCreatedAt()) && now.isBefore(expiresAt) && this.audience.equals(audience)
			&& MessageDigest.isEqual(this.browserDigest, browserDigest) && MessageDigest.isEqual(this.flowDigest, flowDigest)
			&& (flowDigest != null || Objects.equals(this.subjectId, subjectId));
	}
}
