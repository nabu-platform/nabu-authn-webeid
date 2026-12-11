CREATE TABLE subject_credential_webeid (
	id uuid PRIMARY KEY REFERENCES subject_credentials(id),
	created_at timestamptz NOT NULL,
	fingerprint bytea NOT NULL UNIQUE CHECK (octet_length(fingerprint) = 32)
);

CREATE TABLE webeid_challenges (
	id uuid PRIMARY KEY,
	created_at timestamptz NOT NULL,
	expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
	audience varchar(100) NOT NULL,
	browser_digest bytea NOT NULL CHECK (octet_length(browser_digest) = 32),
	nonce varchar(44) NOT NULL CHECK (length(nonce) = 44),
	flow_digest bytea UNIQUE CHECK (octet_length(flow_digest) = 32),
	subject_id uuid REFERENCES subjects(id),
	CHECK (flow_digest IS NOT NULL OR subject_id IS NOT NULL)
);
CREATE INDEX webeid_challenges_expiry ON webeid_challenges (expires_at);
