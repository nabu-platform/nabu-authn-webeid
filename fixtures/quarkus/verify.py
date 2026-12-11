#!/usr/bin/env python3
"""Package and test private fixture variants. Only loopback runtime connections."""
from base64 import b64encode
from http.client import HTTPConnection
from hashlib import sha256
import json
import os
from pathlib import Path
from queue import Queue
import re
import secrets
import socket
import subprocess
import sys
import tempfile
from threading import Thread

ROOT = Path(__file__).resolve().parent
WORK = ROOT.parents[2]
HERE = Path(os.environ["FIXTURE_RUN_ROOT"]).resolve(strict=True)
MAVEN = ["mvn", "-o", "-B", f"-s={HERE / 'settings.xml'}", f"-t={HERE / 'toolchains.xml'}",
	f"-Dmaven.repo.local={HERE / 'm2'}", f"-Duser.home={HERE / 'home'}"]
PG = Path(os.environ.get("PG_BIN", "/usr/lib/postgresql/16/bin"))
ORIGIN = "https://fixture.example"
CSRF = {"Origin": ORIGIN, "Nabu-Auth-CSRF": "1", "Sec-Fetch-Site": "same-origin"}


def run(command, **kwargs):
	return subprocess.run(command, check=True, **kwargs)


def start(command, path, ready, env=None):
	process = subprocess.Popen(command, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
	queue = Queue()
	def capture():
		with path.open("w") as log:
			for line in process.stdout:
				log.write(line)
				log.flush()
				match = ready.search(line)
				if match:
					queue.put(match)
		queue.put(None)
	thread = Thread(target=capture)
	thread.start()
	try:
		match = queue.get(timeout=60)
		assert match is not None, f"Process startup failed: {path.name}"
		return process, thread, match
	except BaseException:
		print(f"Fixture startup failed, see private {path}", file=sys.stderr)
		stop(process, thread, None)
		raise


def stop(process, thread, _):
	process.terminate()
	try:
		process.wait(timeout=20)
	except subprocess.TimeoutExpired:
		print("Fixture needed forced shutdown", file=sys.stderr)
		process.kill()
		process.wait(timeout=5)
	finally:
		thread.join(timeout=5)


def call(port, path, method="GET", body=None, headers=None):
	connection = HTTPConnection("127.0.0.1", port, timeout=12)
	try:
		connection.request(method, path, json.dumps(body) if body is not None else None,
			{"Content-Type": "application/json", **(headers or {})})
		response = connection.getresponse()
		return response.status, response.read().decode(), response.headers
	finally:
		connection.close()


def expect(reply, status, code=None, cookie=False):
	assert reply[0] == status, (reply[0], status)
	if code is not None:
		assert json.loads(reply[1]) == {"status": code}
	if status in (200, 400, 401, 403, 429, 503):
		assert reply[2]["Cache-Control"] == "no-store"
	assert bool(reply[2].get_all("Set-Cookie", [])) == cookie
	return reply


def enabled(port, sql, private):
	a, b = (private / "sessions").read_text().splitlines()
	path = "/api/fixture/webeid/"
	issued = []
	def post(action, body, session=a, headers=None):
		cookie = {"Cookie": "__Host-fixture-browser=" + session} if session else {}
		return call(port, path + action, "POST", body, {**CSRF, **cookie, **(headers or {})})
	def begin(identifier):
		result = json.loads(expect(post("start", {"identifier": identifier}), 200)[1])
		assert result.keys() == {"id", "flow", "nonce"}
		issued.extend(result.values())
		return result
	def signed(start, name):
		challenge = sha256(ORIGIN.encode()).digest() + sha256(start["nonce"].encode()).digest()
		result = run(["openssl", "dgst", "-sha256", "-sign", private / (name + ".key"), "-keyform", "DER"],
			input=challenge, capture_output=True)
		auth = {"format": "web-eid:1.0", "algorithm": "RS256", "unverifiedCertificate": (private / (name + ".cert")).read_text(),
			"signature": b64encode(result.stdout).decode()}
		issued.extend((auth["signature"], auth["unverifiedCertificate"]))
		return {"id": start["id"], "flow": start["flow"], "authToken": auth}
	def count():
		result = call(port, path + "ocsp-count")
		assert result[0] == 200
		return int(result[1])
	def reset():
		sql("delete from login_throttle_buckets where kind in (5,6)")

	assert count() == 3  # Two authorized enrollments and one forced rollback at startup.
	assert sql("select count(*) from subject_credential_webeid") == "2"
	assert sql("select count(*) from subject_credentials") == "2"
	assert sql("select count(*) from webeid_challenges") == "0"
	assert sql("select count(*) from subject_tokens") == "0"
	for action in ("enroll", "enrollment", "enrollment/start"):
		assert post(action, {})[0] == 404
	for route in ("/api/auth/login", "/api/auth/login/proofs", "/api/auth/refresh", "/api/auth/oidc/start"):
		assert call(port, route, "POST", {}, CSRF)[0] == 404, route
	for route in ("/api", "/api/not-a-route", "/apiary"):
		assert call(port, route)[0] == 404
	assert call(port, "/api/fixture/guarded")[0] == 401

	# The real source limiter admits two start requests; forwarding headers cannot reset that budget.
	main = begin("allowed")
	begin("allowed")
	expect(post("start", {"identifier": "allowed"}, headers={"X-Forwarded-For": "192.0.2.1"}), 429, "rate_limited")
	assert count() == 3
	reset()
	body = signed(main, "allowed")
	for change in ({"Origin": "https://wrong.example"}, {"Nabu-Auth-CSRF": ""}, {"Sec-Fetch-Site": "cross-site"}):
		expect(post("complete", body, headers=change), 403, "csrf_rejected")
	expect(post("complete", {**body, "browserBinding": a}, session=None), 401, "rejected")
	expect(post("complete", {**body, "browserBinding": a}, session=b), 401, "rejected")
	expect(post("complete", body, headers={"Cookie": f"__Host-fixture-browser={a}; __Host-fixture-browser={b}"}), 401, "rejected")
	assert count() == 3

	reset()
	# Exhaust the actual response budget using an unknown transaction; valid pending assertion never reaches OCSP.
	fake = {**body, "id": "00000000-0000-0000-0000-000000000000"}
	expect(post("complete", fake), 401, "rejected")
	expect(post("complete", body, headers={"X-Forwarded-For": "192.0.2.2"}), 429, "rate_limited")
	assert count() == 3
	reset()
	reply = expect(post("complete", body), 200, "authenticated", cookie=True)
	[cookie] = reply[2].get_all("Set-Cookie")
	assert cookie.startswith("__Host-nabu-active=") and all(x in cookie.lower() for x in ("secure", "httponly", "samesite=strict", "path=/"))
	assert "domain=" not in cookie.lower()
	active = cookie.split(";", 1)[0]
	issued.append(active.split("=", 1)[1])
	assert call(port, "/api/fixture/guarded", headers={"Cookie": active})[:2] == (200, "one-local-proof")
	assert call(port, "/api/fixture/role", headers={"Cookie": active})[0] == 403
	assert call(port, "/api/fixture/guarded", headers={"Authorization": "Bearer " + active.split("=", 1)[1]})[0] == 401
	assert count() == 4
	reset()
	expect(post("complete", body), 401, "rejected")
	assert count() == 4
	reset()
	expect(post("complete", signed(begin("policy-denied"), "denied")), 401, "rejected")
	assert count() == 5
	reset()
	expect(post("complete", signed(begin("allowed"), "untrusted")), 401, "rejected")
	assert count() == 5
	assert sql("select count(*) from subject_tokens") == "1"
	assert sql("select count(*) from subject_authentication_proofs where verified_at is not null") == "1"
	# Fail after proof commit, inside the separate session-issuance JTA transaction.
	sql("create function fixture_session_error() returns trigger language plpgsql as $$ begin "
		"raise exception 'fixture forced session error' using detail = encode((select fingerprint from "
		"subject_credential_webeid order by id limit 1), 'hex') || ' WEBEID_PRIVATE_DN_MARKER'; end $$; "
		"create trigger fixture_session_error before insert on subject_tokens for each row execute function fixture_session_error()")
	try:
		reset()
		broken = signed(begin("allowed"), "allowed")
		expect(post("complete", broken), 503, "unavailable")
		assert count() == 6
		assert sql("select count(*) from subject_tokens") == "1"
		assert sql("select count(*) from subject_authentications where succeeded_at is not null") == "1"
		assert sql("select count(*) from subject_authentication_proofs where verified_at is not null") == "2"
	finally:
		sql("drop trigger fixture_session_error on subject_tokens")
	reset()
	expect(post("complete", broken), 401, "rejected")
	assert count() == 6
	issued.extend(sql("select encode(fingerprint, 'hex') from subject_credential_webeid").splitlines())
	return issued + [a, b]


def main():
	if not HERE.samefile(ROOT.parents[3]) or not (HERE / "m2").is_dir():
		raise SystemExit("Run only inside the private snapshot with a detached Maven cache")
	with tempfile.TemporaryDirectory(prefix="host-pg-", dir=HERE) as temporary:
		pgroot = Path(temporary)
		password = pgroot / "password"
		password.write_text(secrets.token_hex(32) + "\n")
		env = {"PATH": os.environ["PATH"], "LC_ALL": "C"}
		run([PG / "initdb", "-D", pgroot / "data", "--username=nabu_auth_fixture", "--auth=scram-sha-256", f"--pwfile={password}", "--encoding=UTF8"], env=env, stdout=subprocess.DEVNULL)
		with socket.socket() as reserve:
			reserve.bind(("127.0.0.1", 0))
			port = reserve.getsockname()[1]
		server = start([PG / "postgres", "-D", pgroot / "data", "-h", "127.0.0.1", "-p", str(port), "-k", pgroot,
			"-c", "log_error_verbosity=terse", "-c", "log_min_error_statement=panic", "-c", "log_statement=none",
			"-c", "log_parameter_max_length=0", "-c", "log_parameter_max_length_on_error=0"],
			pgroot / "postgres.log", re.compile("ready to accept connections"), env)
		def sql(statement, database="postgres"):
			return run([PG / "psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-h", "127.0.0.1", "-p", str(port), "-U", "nabu_auth_fixture", "-d", database, "-c", statement],
				env={**env, "PGPASSWORD": password.read_text().strip()}, capture_output=True, text=True).stdout.strip()
		try:
			for name in ("disabled", "enabled"):
				database = "webeid_" + name
				sql("create database " + database)
				private = pgroot / name
				private.mkdir(mode=0o700)
				on = name != "disabled"
				with (HERE / f"package-{name}.log").open("w") as log:
					args = [] if on else ["-Dquarkus.arc.exclude-types=be.nabu.authn.webeid.WebEidProvider,be.nabu.authn.webeid.WebEidLogin,be.nabu.authn.webeid.WebEidChallenges"]
					run([*MAVEN, f"-Dfixture.webeid.enabled={str(on).lower()}", *args, "clean", "package"], cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
				hostenv = {**env, "QUARKUS_DATASOURCE_JDBC_URL": f"jdbc:postgresql://127.0.0.1:{port}/{database}",
					"QUARKUS_DATASOURCE_USERNAME": "nabu_auth_fixture", "QUARKUS_DATASOURCE_PASSWORD": password.read_text().strip()}
				command = ["java", f"-Dfixture.pg.root={pgroot}", f"-Dfixture.secrets={private}", "-Dnabu.auth.throttle.http-login.limit=2",
					"-Dnabu.auth.throttle.http-response.limit=1", "-Dnabu.auth.throttle.guess.limit=20", "-Dhttp.nonProxyHosts=127.0.0.1",
					"-Djava.net.useSystemProxies=false"]
				if not on:
					command += ["-Dfixture.webeid.enabled=true"]
				command += ["-jar", "target/quarkus-app/quarkus-run.jar"]
				log = HERE / f"host-{name}.log"
				host = start(command, log, re.compile(r"Listening on: http://127\.0\.0\.1:(\d+)"), hostenv)
				try:
					hostport = int(host[2][1])
					assert call(hostport, "/api/fixture/ready")[:2] == (200, "fixture-ready")
					if not on:
						for route in ("start", "complete", "ocsp-count"):
							assert call(hostport, "/api/fixture/webeid/" + route, "GET" if route == "ocsp-count" else "POST", {})[0] == 404
						assert not list(private.iterdir())
						assert sql("select to_regclass('subject_credential_webeid') is null", database) == "t"
						assert call(hostport, "/api/fixture/guarded")[0] == 401
						print("Disabled build: no Web eID routes, issuer material, or migration; protected route stays guarded")
					else:
						markers = enabled(hostport, lambda statement: sql(statement, database), private)
				finally:
					stop(*host)
				if on:
					captured = log.read_text() + (pgroot / "postgres.log").read_text()
					assert all(event in captured for event in ("fixture forced enrollment error", "fixture_sanitized_enrollment_rollback",
						"fixture forced session error", "webeid_login_completion_failed"))
					assert "WEBEID_PRIVATE_DN_MARKER" not in captured
					assert (private / "fingerprint").read_text().lower() not in captured.lower()
					assert all(marker not in captured for marker in markers)
					print("OCSP counts: bootstrap 3; source/CSRF/binding denials +0; success +1; replay +0; policy denial +1; untrusted +0; issuance rollback +1")
					print("Enabled build: routes, CSRF, browser binding, source admission/OCSP counts, cookie policy, JTA rollback and redaction PASS")
			with (HERE / "package-unconfigured.log").open("w") as log:
				result = subprocess.run([*MAVEN, "-Dfixture.webeid.enabled=false", "clean", "package"],
					cwd=ROOT, stdout=log, stderr=subprocess.STDOUT)
			assert result.returncode != 0 and not (ROOT / "target/quarkus-app/quarkus-run.jar").exists()
			assert "Unsatisfied dependency for type be.nabu.authn.webeid.WebEidProvider$Configuration" in (HERE / "package-unconfigured.log").read_text()
			print("Module present without producer or disabled-bean exclusion: Arc augmentation refused; no runnable package")
		finally:
			stop(*server)


if __name__ == "__main__":
	os.umask(0o077)
	main()
