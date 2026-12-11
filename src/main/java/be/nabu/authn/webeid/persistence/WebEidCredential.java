package be.nabu.authn.webeid.persistence;

import be.nabu.authn.persistence.Row;
import be.nabu.authn.persistence.SubjectCredential;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.MapsId;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;

@Entity(name = "WebEidCredential")
@Table(name = "subject_credential_webeid")
public class WebEidCredential extends Row {
	@MapsId
	@OneToOne(optional = false)
	@JoinColumn(name = "id")
	private SubjectCredential credential;

	@Column(name = "fingerprint", nullable = false, updatable = false)
	private byte[] fingerprint;

	protected WebEidCredential() {}

	public byte[] getFingerprint() { return fingerprint.clone(); }
}
