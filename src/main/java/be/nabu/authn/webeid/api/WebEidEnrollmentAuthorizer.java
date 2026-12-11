package be.nabu.authn.webeid.api;

import java.util.UUID;

/** Host decision using independently verified, request-scoped actor and operation authority. No default allow. */
public interface WebEidEnrollmentAuthorizer {
	boolean allows(String audience, UUID subjectId);
}
