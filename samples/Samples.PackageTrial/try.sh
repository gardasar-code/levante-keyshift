#!/usr/bin/env bash
# Tries the packages from nuget.org in an application with Vault, OpenBao and PostgreSQL in containers, then deletes the containers.
# Needs Docker, OpenSSL 3 and the .NET SDK. Takes less than a minute after the images are downloaded.
# Usage: samples/Samples.PackageTrial/try.sh [version]    Without a version: the one in the project file.
set -euo pipefail
cd "$(dirname "$0")"

docker info > /dev/null 2>&1 || { echo "Docker is not running." >&2; exit 2; }
# LibreSSL of macOS creates certificates that the servers do not accept.
if [[ ! "$(openssl version)" =~ ^OpenSSL\ [3-9] ]]; then
  echo "OpenSSL 3 is required, found: $(openssl version). On macOS: brew install openssl@3 and put it first in PATH." >&2
  exit 2
fi

# The same servers as in the stand.
image() {
  local version
  version=$(sed -nE "s|.*AddTransitServer\(\"[a-z]+\", \"$1\", \"([0-9.]+)\".*|\1|p" ../Samples.AppHost/Program.cs)
  [[ -n "$version" ]] || { echo "There is no version of $1 in Samples.AppHost/Program.cs." >&2; return 1; }
  echo "$1:$version"
}
vault_image=$(image hashicorp/vault)
openbao_image=$(image openbao/openbao)
postgres_image=postgres:$(sed -nE 's|.*AddPostgres\(.*WithImageTag\("([0-9.]+)"\).*|\1|p' ../Samples.AppHost/Program.cs)

work=$(mktemp -d)
vault="keyshift-trial-vault-$$"
openbao="keyshift-trial-openbao-$$"
postgres="keyshift-trial-postgres-$$"
cleanup() {
  local status=$?
  set +e
  if [[ $status != 0 && -s "$work/setup.log" ]]; then tail -n 50 "$work/setup.log" >&2; fi
  docker rm -f -v "$vault" "$openbao" "$postgres" > /dev/null 2>&1
  if ((status > 128)); then
    # Docker may finish starting a container after the script was interrupted.
    sleep 2
    docker rm -f -v "$vault" "$openbao" "$postgres" > /dev/null 2>&1
  fi
  rm -r "$work"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# A copy, so the repository stays unchanged and two versions can be tried at the same time.
mkdir "$work/source"
cp ./*.cs ./*.csproj ./*.json ./*.props ../../nuget.config "$work/source/"
build=(-c Release --nologo -v quiet -o "$work/app")
if [[ -n "${1:-}" ]]; then
  rm "$work/source/packages.lock.json"
  build+=("-p:KeyshiftVersion=$1" "-p:RestoreLockedMode=false")
fi
dotnet build "$work/source/Samples.PackageTrial.csproj" "${build[@]}"

# A CA for this run. The directory of mktemp is accessible only to the current user, so the server key inside it may be readable
# for the users of the containers.
mkdir "$work/tls"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=Keyshift trial CA" -days 1 \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout "$work/ca.key" -out "$work/tls/ca.crt" 2>> "$work/setup.log"
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=localhost" \
  -keyout "$work/tls/server.key" -out "$work/server.csr" 2>> "$work/setup.log"
openssl x509 -req -in "$work/server.csr" -CA "$work/tls/ca.crt" -CAkey "$work/ca.key" -set_serial "0x$(openssl rand -hex 8)" -days 1 \
  -extfile <(printf 'subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n') -out "$work/tls/server.crt" 2>> "$work/setup.log"
cat > "$work/tls/listener.hcl" << 'EOF'
listener "tcp" {
  address       = "0.0.0.0:8300"
  tls_cert_file = "/tls/server.crt"
  tls_key_file  = "/tls/server.key"
}
EOF
chmod 755 "$work/tls"
chmod 644 "$work"/tls/*

root_token=$(openssl rand -hex 16)
export VAULT_DEV_ROOT_TOKEN_ID="$root_token" BAO_DEV_ROOT_TOKEN_ID="$root_token" VAULT_TOKEN="$root_token" BAO_TOKEN="$root_token"
POSTGRES_PASSWORD=$(openssl rand -hex 16)
export POSTGRES_PASSWORD

# wait_for <container> <command...>
wait_for() {
  local container="$1" attempts=120
  shift
  until docker exec "$container" "$@" > /dev/null 2>&1; do
    if ((--attempts == 0)) || [[ $(docker inspect -f '{{.State.Running}}' "$container") != true ]]; then
      echo "$container did not start:" >&2
      # The log of a development server has its keys. They are random and die with the container.
      docker logs --tail 20 "$container" 2>&1 | sed -e "s/$root_token/***/g" -e 's/\(Unseal Key: \).*/\1***/' >&2
      exit 1
    fi
    sleep 0.5
  done
}

# Starts a development server, creates the key and writes the token of the application. The administrator uses HTTP inside the
# container, only the TLS port is published.
start() {
  local container="$1" image="$2" cli="$3" prefix="$4"
  docker run -d --name "$container" --cap-add=IPC_LOCK -e "${prefix}_DEV_ROOT_TOKEN_ID" -e "${prefix}_TOKEN" \
    -e "${prefix}_ADDR=http://127.0.0.1:8200" -v "$work/tls:/tls:ro" -p 127.0.0.1::8300 \
    "$image" server -dev -config=/tls/listener.hcl > /dev/null
  wait_for "$container" "$cli" status
  {
    docker exec "$container" "$cli" secrets enable transit
    docker exec "$container" "$cli" write -f transit/keys/profile
    docker exec -i "$container" "$cli" policy write keyshift-app - << 'EOF'
path "transit/encrypt/profile" { capabilities = ["update"] }
path "transit/decrypt/profile" { capabilities = ["update"] }
EOF
  } >> "$work/setup.log" 2>&1
  (umask 077 && docker exec "$container" "$cli" token create -policy=keyshift-app -no-default-policy -ttl=1h -field=token \
    > "$work/$cli.token")
}
docker run -d --name "$postgres" -e POSTGRES_PASSWORD -p 127.0.0.1::5432 "$postgres_image" > /dev/null
start "$vault" "$vault_image" vault VAULT
start "$openbao" "$openbao_image" bao BAO
# Over TCP: during its first start the image runs a temporary server that listens only on a socket.
wait_for "$postgres" pg_isready -h 127.0.0.1 -U postgres
# The servers work: a later failure is explained by the application.
: > "$work/setup.log"

echo "Servers: $vault_image, $openbao_image, $postgres_image"
echo '{ "Keyshift": { "Policies": [ { "Write": { "ProviderId": "vault-a", "KeyId": "profile-key" } } ] } }' > "$work/route.json"
postgres_port=$(docker port "$postgres" 5432/tcp)
export ConnectionStrings__profiles="Host=127.0.0.1;Port=${postgres_port##*:};Username=postgres;Password=$POSTGRES_PASSWORD;Database=postgres"
# The application administers the servers through docker, it gets neither the root token nor a way to read it from its settings.
unset VAULT_DEV_ROOT_TOKEN_ID BAO_DEV_ROOT_TOKEN_ID VAULT_TOKEN BAO_TOKEN
dotnet "$work/app/Samples.PackageTrial.dll" \
  "--Stand:RouteFile=$work/route.json" \
  "--Stand:VaultContainer=$vault" \
  "--Stand:VaultTokenFile=$work/vault.token" \
  "--Providers:vault-a:Address=https://$(docker port "$vault" 8300/tcp)" \
  "--Providers:vault-a:CaCertificateFile=$work/tls/ca.crt" \
  "--Providers:vault-a:TokenFile=$work/vault.token" \
  "--Providers:openbao-b:Address=https://$(docker port "$openbao" 8300/tcp)" \
  "--Providers:openbao-b:CaCertificateFile=$work/tls/ca.crt" \
  "--Providers:openbao-b:TokenFile=$work/bao.token"
