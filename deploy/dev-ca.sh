#!/usr/bin/env bash
# Makes a development certificate authority and a server certificate for arg-server
# (docs/m2/DESIGN.md section 6, "Transport"). Only development builds of the app trust it, and
# only when ARG_SERVER_CA names its certificate; never add it to a system's trust store.
#
# DIR/ca.key, DIR/ca.pem          the authority, made once and kept (P-256, 2 years)
# DIR/server.key, DIR/server.pem  the server's key and certificate for the given IP addresses
#                                 and 127.0.0.1, made anew each time (30 days)
# Copy only ca.pem to other machines.
#
# Usage: deploy/dev-ca.sh DIR [IP...]      Needs openssl (OpenSSL or macOS's LibreSSL).
set -euo pipefail
[ $# -ge 1 ] || { sed -n '2,13p' "$0" >&2; exit 2; }
dir=$1
shift
umask 077
mkdir -p "$dir"
cd "$dir"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/arg-ca.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

newkey() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

if [ ! -f ca.key ] || [ ! -f ca.pem ]; then
    cat >"$tmp/ca.cnf" <<'CNF'
[req]
prompt = no
distinguished_name = dn
x509_extensions = ext
[dn]
CN = Arg development CA (this machine only)
[ext]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign
subjectKeyIdentifier = hash
CNF
    newkey ca.key
    openssl req -x509 -new -key ca.key -sha256 -days 730 -config "$tmp/ca.cnf" -out ca.pem
fi

names="IP:127.0.0.1"
for ip in "$@"; do
    case "$ip" in
        127.0.0.1) ;;
        *[!0-9a-fA-F.:]* | "") echo "not an IP address: $ip" >&2; exit 2 ;;
        *) names="$names,IP:$ip" ;;
    esac
done
cat >"$tmp/server.cnf" <<CNF
[req]
prompt = no
distinguished_name = dn
[dn]
CN = arg-server (development)
[ext]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = $names
CNF
newkey server.key
openssl req -new -key server.key -sha256 -config "$tmp/server.cnf" -out "$tmp/server.csr"
openssl x509 -req -in "$tmp/server.csr" -CA ca.pem -CAkey ca.key -sha256 -days 30 \
    -set_serial "0x$(openssl rand -hex 16 | sed 's/^./1/')" \
    -extfile "$tmp/server.cnf" -extensions ext -out server.pem 2>/dev/null
chmod 644 ca.pem server.pem
