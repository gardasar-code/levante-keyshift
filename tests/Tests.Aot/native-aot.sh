#!/usr/bin/env bash
# Publishes the application of this directory with Native AOT on both target frameworks and runs it against Vault and OpenBao
# over TLS, OpenBao also asks for a client certificate. A trimming or AOT warning is a failure. Needs Docker, OpenSSL 3 and the
# native toolchain: clang on Linux, the command line tools on macOS. Two runs in one worktree at the same time break each other.
# Usage: tests/Tests.Aot/native-aot.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

docker info > /dev/null 2>&1 || { echo "Docker is not running." >&2; exit 1; }
# LibreSSL of macOS creates certificates that the servers do not accept.
if [[ ! "$(openssl version)" =~ ^OpenSSL\ [3-9] ]]; then
  echo "OpenSSL 3 is required, found: $(openssl version). On macOS: brew install openssl@3 and put it first in PATH." >&2
  exit 1
fi

# The same servers as in the stand.
image() {
  local version
  version=$(sed -nE "s|.*AddTransitServer\(\"[a-z]+\", \"$1\", \"([0-9.]+)\".*|\1|p" samples/Samples.AppHost/Program.cs)
  [[ -n "$version" ]] || { echo "There is no version of $1 in samples/Samples.AppHost/Program.cs." >&2; return 1; }
  echo "$1:$version"
}
vault_image=$(image hashicorp/vault)
openbao_image=$(image openbao/openbao)

work=$(mktemp -d)
vault="keyshift-aot-vault-$$"
openbao="keyshift-aot-openbao-$$"
# The trap also runs inside a block whose output goes to setup.log, so the log is printed to a copy of stderr.
exec 3>&2
cleanup() {
  if [[ $? != 0 ]]; then
    if [[ -s "$work/setup.log" ]]; then tail -n 50 "$work/setup.log" >&3 || true; fi
    # The log of a development server has its keys. They are random and die with the container.
    for container in "$vault" "$openbao"; do
      docker logs --tail 30 "$container" 2>&1 | sed -e "s/${root_token:-no-token-yet}/***/g" -e 's/\(Unseal Key: \).*/\1***/' >&3 || true
    done
  fi
  docker rm -f -v "$vault" "$openbao" > /dev/null 2>&1 || true
  rm -r "$work"
}
trap cleanup EXIT

name=Levante.Keyshift.Tests.Aot
for framework in net10.0 net11.0; do
  # Without the files of an earlier run the application is always compiled again, and the map checked below is the new one.
  rm -f tests/Tests.Aot/obj/Release/"$framework"/*/native/"$name".*
  dotnet publish tests/Tests.Aot -c Release -f "$framework" -p:Aot=true -o "$work/$framework" --nologo -v quiet

  # A suppressed warning would hide the reflection-based binding, which loses settings without an error.
  map=$(ls tests/Tests.Aot/obj/Release/"$framework"/*/native/"$name.map.xml")
  for assembly in Levante_Keyshift Levante_Keyshift_Vault; do
    if ! grep -q "\"${assembly}_Microsoft_Extensions_Configuration_Binder_SourceGeneration__BindingExtensions" "$map"; then
      echo "$framework: there is no generated configuration binding of $assembly in the application." >&2
      exit 1
    fi
  done
  if grep -q "_ConfigurationBinder__Bind" "$map"; then
    echo "$framework: the application contains the reflection-based configuration binding." >&2
    exit 1
  fi
done

# A CA for this run. The directory of mktemp is accessible only to the current user, so the server keys inside it may be readable
# for the users of the containers.
mkdir "$work/server"
issue() {
  local file="$1" subject="$2" extensions="$3"
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$subject" \
    -keyout "$file.key" -out "$file.csr" 2>> "$work/setup.log"
  openssl x509 -req -in "$file.csr" -CA "$work/server/ca.crt" -CAkey "$work/ca.key" -set_serial "0x$(openssl rand -hex 8)" \
    -days 1 -extfile <(echo "$extensions") -out "$file.crt" 2>> "$work/setup.log"
}
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=Keyshift AOT CA" -days 1 \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$work/ca.key" -out "$work/server/ca.crt" 2>> "$work/setup.log"
issue "$work/server/server" localhost $'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth'
issue "$work/client" keyshift-client "extendedKeyUsage=clientAuth"

listener() {
  cat << EOF
listener "tcp" {
  address       = "0.0.0.0:8300"
  tls_cert_file = "/tls/server.crt"
  tls_key_file  = "/tls/server.key"
  $1
}
EOF
}
listener "" > "$work/server/tls.hcl"
listener $'tls_require_and_verify_client_cert = true\n  tls_client_ca_file = "/tls/ca.crt"' > "$work/server/mtls.hcl"
chmod 755 "$work/server"
chmod 644 "$work"/server/*

root_token=$(openssl rand -hex 16)
export VAULT_DEV_ROOT_TOKEN_ID="$root_token" BAO_DEV_ROOT_TOKEN_ID="$root_token"
export VAULT_TOKEN="$root_token" BAO_TOKEN="$root_token"

# Starts a development server, creates the key and writes the token of the application. The administrator uses HTTP inside the
# container, only the TLS port is published.
start() {
  local container="$1" image="$2" cli="$3" prefix="$4" config="$5"
  docker run -d --name "$container" --cap-add=IPC_LOCK -e "${prefix}_DEV_ROOT_TOKEN_ID" -e "${prefix}_TOKEN" \
    -e "${prefix}_ADDR=http://127.0.0.1:8200" -v "$work/server:/tls:ro" -p 127.0.0.1::8300 \
    "$image" server -dev "-config=/tls/$config" > /dev/null
  local attempts=60
  until docker exec "$container" "$cli" status > /dev/null 2>&1; do
    if ((--attempts == 0)) || [[ $(docker inspect -f '{{.State.Running}}' "$container") != true ]]; then
      echo "$container did not start." >&2
      exit 1
    fi
    sleep 0.5
  done
  {
    docker exec "$container" "$cli" secrets enable transit
    docker exec "$container" "$cli" write -f transit/keys/profile
    docker exec "$container" "$cli" write transit/keys/profile-email-index type=hmac key_size=32
    docker exec -i "$container" "$cli" policy write keyshift-app - << EOF
path "transit/encrypt/profile" { capabilities = ["update"] }
path "transit/decrypt/profile" { capabilities = ["update"] }
path "transit/hmac/profile-email-index" { capabilities = ["update"] }
EOF
  } >> "$work/setup.log" 2>&1
  (umask 077 && docker exec "$container" "$cli" token create -policy=keyshift-app -no-default-policy -ttl=1h -field=token \
    > "$work/$cli.token")
}
start "$vault" "$vault_image" vault VAULT tls.hcl
start "$openbao" "$openbao_image" bao BAO mtls.hcl
# The servers work: a later failure is explained by the application.
: > "$work/setup.log"

for framework in net10.0 net11.0; do
  echo "== $framework"
  "$work/$framework/$name" \
    "--Providers:vault-a:Address=https://$(docker port "$vault" 8300/tcp)" \
    "--Providers:vault-a:CaCertificateFile=$work/server/ca.crt" \
    "--Providers:vault-a:TokenFile=$work/vault.token" \
    "--Providers:openbao-b:Address=https://$(docker port "$openbao" 8300/tcp)" \
    "--Providers:openbao-b:CaCertificateFile=$work/server/ca.crt" \
    "--Providers:openbao-b:TokenFile=$work/bao.token" \
    "--Providers:openbao-b:ClientCertificateFile=$work/client.crt" \
    "--Providers:openbao-b:ClientCertificateKeyFile=$work/client.key"
done
