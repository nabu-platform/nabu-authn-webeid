#!/bin/sh
set -eu
umask 077
module=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
core=$module/../nabu-authn
fixture=$(mktemp -d "${TMPDIR:-/tmp}/nabu-authn-webeid.XXXXXX")
trap 'rm -rf -- "$fixture"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir "$fixture/core" "$fixture/home"
cp -R "$core/src" "$core/scripts" "$core/pom.xml" "$fixture/core/"
printf '<settings/>\n' > "$fixture/settings.xml"
printf '<toolchains/>\n' > "$fixture/toolchains.xml"
export TMPDIR="$fixture"
mvn -f "$fixture/core/pom.xml" -s "$fixture/settings.xml" -t "$fixture/toolchains.xml" -Duser.home="$fixture/home" -Dmaven.repo.local="$fixture/repository" -Dmaven.test.skip=true install
python3 "$fixture/core/scripts/verify-postgresql.py" -f "$module/pom.xml" -s "$fixture/settings.xml" -t "$fixture/toolchains.xml" -Duser.home="$fixture/home" -Dmaven.repo.local="$fixture/repository" > "$fixture/verify.log" 2>&1 || {
	printf '%s\n' "Verification failed; rerun the documented fixture in a private directory for raw diagnostics." >&2
	exit 1
}
if [ ! -s "$fixture/fixture-fingerprint.txt" ] || grep -qiF 'WEBEID_PRIVATE_DN_MARKER' "$fixture/verify.log" \
		|| grep -qiFf "$fixture/fixture-fingerprint.txt" "$fixture/verify.log"; then
	printf '%s\n' "Missing fingerprint check or private value in fixture output; refusing to publish log." >&2
	exit 1
fi
cat "$fixture/verify.log"
printf '%s\n' "Web eID fixture output: DN and certificate fingerprint markers absent."
