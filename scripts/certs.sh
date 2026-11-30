#!/bin/sh
#
# lynx — make a network's certificates with openssl, outside lynx's code.
#
# lynx makes no certificate and no key: it validates the chains it is given, under its profile
# (specs/002-certificates). This script is the repository's own way to make them — an operator may use
# any tool that writes the same profile. Every key is Ed25519, in PKCS #8 PEM, readable only by its
# owner; every certificate is PEM. No file that exists is ever overwritten.
#
#   sh scripts/certs.sh root    <out>                 a root:   <out>.key.pem, <out>.pem
#   sh scripts/certs.sh anchor  <issuer> <out>        an anchor signed by <issuer> (its .key.pem, .pem)
#   sh scripts/certs.sh leaf    <issuer> <out>        a node's leaf signed by <issuer>
#   sh scripts/certs.sh inspect <cert.pem>            subject, issuer, validity, constraints, key
#   sh scripts/certs.sh testset <dir>                 the throwaway chains the tests read
#
# Options, before the arguments of root, anchor and leaf:
#   --days N         validity in days (root 3650, anchor 1825, leaf 365)
#   --pathlen N      authorities below a root or an anchor (root 1, anchor 0)
#   --name TEXT      the subject's common name (default: the basename of <out>, so that no two
#                    identities share a name — a certificate whose subject equals its issuer's is
#                    self-issued, and RFC 5280 does not count it against a path length)
#   --not-before T   --not-after T   explicit validity, as YYYYMMDDHHMMSSZ (overrides --days)
#
# Besides <out>.key.pem and <out>.pem, an anchor and a leaf get <out>.chain.pem: the certificate
# followed by the authorities above it a peer does not hold — what a node presents as its chain. A root
# is never in a chain: every peer holds it.
#
# Exit status: 0 done; 1 openssl failed; 2 wrong usage or a file that would be overwritten.

set -eu

name="certs"

deps() { printf '%s\n' openssl mktemp cat basename od tr tail; }

die() { printf '%s: %s\n' "$name" "$1" >&2; exit "${2:-1}"; }

usage() {
	sed -n '/^#   sh scripts/p' "$0" | sed 's/^#   //' >&2
	exit 2
}

# The files a new identity writes must not exist yet.
fresh() {
	for file in "$@"; do
		[ ! -e "$file" ] || die "$file exists; it is never overwritten" 2
	done
}

# A new Ed25519 key, in PKCS #8 PEM, readable only by its owner.
new_key() {
	(umask 077 && openssl genpkey -algorithm ed25519 -out "$1") || die "making the key $1 failed"
}

# The validity options of openssl for this identity.
validity() {
	if [ -n "$not_before" ] || [ -n "$not_after" ]; then
		[ -n "$not_before" ] && [ -n "$not_after" ] || die "--not-before and --not-after go together" 2
		printf '%s\n' "-not_before" "$not_before" "-not_after" "$not_after"
	else
		printf '%s\n' "-days" "$days"
	fi
}

# A self-signed root: CA, with the path length below it, signing certificates only.
make_root() {
	out="$1"
	fresh "$out.key.pem" "$out.pem"
	new_key "$out.key.pem"
	# shellcheck disable=SC2046 # validity prints one option or value per line, none with spaces
	openssl req -new -x509 -key "$out.key.pem" -out "$out.pem" -subj "/CN=${subject:-$(basename "$out")}" \
		$(validity) \
		-addext "basicConstraints=critical,CA:TRUE,pathlen:${pathlen:-1}" \
		-addext "keyUsage=critical,keyCertSign,cRLSign" \
		-addext "subjectKeyIdentifier=hash" ||
		die "making the root $out.pem failed"
}

# A certificate for a new key, signed by the issuer at $1 with the extensions in $3.
make_signed() {
	issuer="$1" out="$2" extensions="$3" cn="$4"
	[ -r "$issuer.key.pem" ] && [ -r "$issuer.pem" ] || die "the issuer $issuer.key.pem and $issuer.pem must exist" 2
	fresh "$out.key.pem" "$out.pem" "$out.chain.pem"
	new_key "$out.key.pem"
	work="$(mktemp -d)"
	printf '%s\n' "$extensions" "subjectKeyIdentifier=hash" "authorityKeyIdentifier=keyid:always" >"$work/ext"
	openssl req -new -key "$out.key.pem" -subj "/CN=$cn" -out "$work/csr" || { rm -r "$work"; die "making the request for $out failed"; }
	# shellcheck disable=SC2046 # validity prints one option or value per line, none with spaces
	if ! openssl x509 -req -in "$work/csr" -CA "$issuer.pem" -CAkey "$issuer.key.pem" -set_serial "0x$(openssl rand -hex 16)" \
		$(validity) -extfile "$work/ext" -out "$out.pem"; then
		rm -r "$work"
		die "signing $out.pem failed"
	fi
	rm -r "$work"
	# The chain a node presents: this certificate, then the issuer's own chain when the issuer is not
	# a root (a root has no .chain.pem).
	if [ -r "$issuer.chain.pem" ]; then
		cat "$out.pem" "$issuer.chain.pem" >"$out.chain.pem"
	else
		cat "$out.pem" >"$out.chain.pem"
	fi
}

make_anchor() {
	make_signed "$1" "$2" "basicConstraints=critical,CA:TRUE,pathlen:${pathlen:-0}
keyUsage=critical,keyCertSign,cRLSign" "${subject:-$(basename "$2")}"
}

make_leaf() {
	make_signed "$1" "$2" "basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature" "${subject:-$(basename "$2")}"
}

inspect() {
	[ -r "$1" ] || die "cannot read $1" 2
	openssl x509 -in "$1" -noout -subject -issuer -dates -ext basicConstraints,keyUsage || die "reading $1 failed"
	printf 'Ed25519 public key: '
	openssl x509 -in "$1" -noout -pubkey | openssl pkey -pubin -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'
	printf '\n'
}

# The chains the native suites read: good ones, and one broken variant per refusal of the
# specification (002, 003). Run inside the test container; every key is throwaway.
testset() {
	dir="$1"
	mkdir -p "$dir"
	unset subject
	days=3650 pathlen="" not_before="" not_after=""
	make_root "$dir/root"
	make_anchor "$dir/root" "$dir/anchor"
	make_leaf "$dir/anchor" "$dir/node-a"
	make_leaf "$dir/anchor" "$dir/node-b"
	make_leaf "$dir/root" "$dir/direct"
	make_anchor "$dir/root" "$dir/anchor2"
	make_leaf "$dir/anchor2" "$dir/node-c"
	make_root "$dir/admin-root"
	make_leaf "$dir/admin-root" "$dir/admin"
	make_root "$dir/other-root"
	make_anchor "$dir/other-root" "$dir/other-anchor"
	make_leaf "$dir/other-anchor" "$dir/stranger"
	# A leaf that signs another: its issuer is not a CA.
	make_leaf "$dir/node-a" "$dir/under-leaf"
	# Deeper than a group of depth 2 under the root: root → anchor → sub-anchor → leaf.
	pathlen=1 make_anchor "$dir/root" "$dir/deep-anchor"
	pathlen=0 make_anchor "$dir/deep-anchor" "$dir/deep-sub"
	make_leaf "$dir/deep-sub" "$dir/deep-leaf"
	# A path length broken: the anchor allows no authority below it, and signs one.
	make_anchor "$dir/anchor" "$dir/broken-sub"
	make_leaf "$dir/broken-sub" "$dir/broken-leaf"
	# Key usage outside the profile: an anchor that may not sign certificates, and a leaf that may not
	# sign at all.
	make_signed "$dir/root" "$dir/nosign-anchor" "basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,cRLSign" "nosign-anchor"
	make_leaf "$dir/nosign-anchor" "$dir/nosign-leaf"
	make_signed "$dir/anchor" "$dir/wrong-usage" "basicConstraints=critical,CA:FALSE
keyUsage=critical,keyAgreement" "wrong-usage"
	# Too long: five certificates, root at pathlen 3.
	pathlen=3 make_root "$dir/long-root"
	pathlen=2 make_anchor "$dir/long-root" "$dir/long-1"
	pathlen=1 make_anchor "$dir/long-1" "$dir/long-2"
	pathlen=0 make_anchor "$dir/long-2" "$dir/long-3"
	make_leaf "$dir/long-3" "$dir/long-leaf"
	# Expired, and not yet valid.
	not_before=20200101000000Z not_after=20210101000000Z make_leaf "$dir/anchor" "$dir/expired"
	not_before=20900101000000Z not_after=20910101000000Z make_leaf "$dir/anchor" "$dir/future"
	# A key of another algorithm, which lynx refuses (never used for anything else).
	fresh "$dir/p256.key.pem" "$dir/p256.pem"
	(umask 077 && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/p256.key.pem") || die "making the P-256 key failed"
	openssl req -new -x509 -key "$dir/p256.key.pem" -out "$dir/p256.pem" -subj "/CN=other algorithm" -days 3650 \
		-addext "basicConstraints=critical,CA:FALSE" || die "making the P-256 certificate failed"
}

[ "${1:-}" = "-q" ] && { deps; exit 0; }
[ $# -ge 1 ] || usage

command="$1"
shift
days="" pathlen="" subject="" not_before="" not_after=""
while [ $# -gt 0 ]; do
	case "$1" in
	--days) days="$2"; shift 2 ;;
	--pathlen) pathlen="$2"; shift 2 ;;
	--name) subject="$2"; shift 2 ;;
	--not-before) not_before="$2"; shift 2 ;;
	--not-after) not_after="$2"; shift 2 ;;
	--*) usage ;;
	*) break ;;
	esac
done

case "$command" in
root) [ $# -eq 1 ] || usage; days="${days:-3650}"; make_root "$1" ;;
anchor) [ $# -eq 2 ] || usage; days="${days:-1825}"; make_anchor "$1" "$2" ;;
leaf) [ $# -eq 2 ] || usage; days="${days:-365}"; make_leaf "$1" "$2" ;;
inspect) [ $# -eq 1 ] || usage; inspect "$1" ;;
testset) [ $# -eq 1 ] || usage; testset "$1" ;;
*) usage ;;
esac
