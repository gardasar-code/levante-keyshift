#!/usr/bin/env bash
# Tries the manifests in a temporary kind cluster with a test Vault or OpenBao, then deletes the cluster.
# Needs Docker, kind, kubectl, OpenSSL and the .NET SDK. ~/.kube/config is not used. It is not a part of CI.
# Usage: samples/Kubernetes/try.sh [vault|openbao]    KEEP=1 leaves the cluster running.
set -euo pipefail
cd "$(dirname "$0")"

node_image=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
case "${1:-vault}" in
  # The image from the manifests as it is.
  vault) image=$(sed -n 's/^ *image: \(hashicorp\/vault:.*\)$/\1/p' manifests/deployment.yaml) ;;
  # The OpenBao image also has the command vault, so the manifests differ only in the image.
  openbao) image=openbao/openbao:2.7.4@sha256:6e7c059d654591ae0bc342e9d86d7f8e8c63ecc3353d1b7ea9087da302969908 ;;
  *) echo "Usage: $0 [vault|openbao]" >&2; exit 2 ;;
esac

for tool in docker kind kubectl dotnet openssl; do
  command -v "$tool" > /dev/null || { echo "$tool is not installed." >&2; exit 2; }
done
docker info > /dev/null 2>&1 || { echo "Docker is not running." >&2; exit 2; }

cluster="keyshift-$(openssl rand -hex 4)"
created=false
work=$(mktemp -d)
export KUBECONFIG="$work/kubeconfig"

finish() {
  local status=$?
  # A failure in the cleanup must not stop the rest of it.
  set +e
  # Without the file kubectl would ask localhost:8080.
  if [[ $status -ne 0 && -s "$KUBECONFIG" ]]; then
    echo "FAILED. State of the cluster:" >&2
    kubectl get pods -A >&2
    kubectl -n vault logs deployment/vault --tail=30 >&2
    kubectl -n keyshift-demo logs deployment/keyshift-demo --all-containers --tail=30 >&2
  fi
  if [[ "${KEEP:-}" == 1 && -s "$KUBECONFIG" ]]; then
    echo "The cluster is left. To use it:  export KUBECONFIG=$KUBECONFIG"
    echo "The directory $work holds the key of the test CA and the root token of the test server."
    echo "To delete both:  kind delete cluster --name $cluster; rm -r $work"
    exit "$status"
  fi
  if [[ $created == true ]]; then kind delete cluster --name "$cluster"; fi
  rm -r "$work"
  exit "$status"
}
trap finish EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "$*" >&2; exit 1; }

# Runs the command once a second until it succeeds: eventually <seconds> <what> <command...>
eventually() {
  local deadline=$((SECONDS + $1)) what="$2"
  shift 2
  until "$@"; do
    if ((SECONDS >= deadline)); then fail "Timeout: $what."; fi
    sleep 1
  done
}

app() { kubectl -n keyshift-demo exec deployment/keyshift-demo -c app -- "$@"; }
agent() { kubectl -n keyshift-demo exec deployment/keyshift-demo -c vault-agent -- "$@"; }
# The commands run with the root token of the test server.
server() { kubectl -n vault exec -i deployment/vault -- "$@"; }
# Runs a vault command with the token from the standard input.
with_token() { server sh -c 'VAULT_TOKEN=$(cat) exec vault "$@"' sh "$@"; }
# Logs in with the service account token from the standard input.
login() { server vault write auth/kubernetes/login role=keyshift-demo jwt=- 2>&1; }
# Succeeds only on the answer 403, not on any other error.
is_refused() { [[ $("$@" 2>&1 || true) == *"Code: 403"* ]]; }
successes() { kubectl -n keyshift-demo logs deployment/keyshift-demo -c app | grep -c '^OK$' || true; }
more_successes_than() { [[ $(successes) -gt $1 ]]; }
# Prints a manifest with the tested image instead of any version of hashicorp/vault.
manifest() {
  local text
  text=$(sed -E "s|image: hashicorp/vault:.*$|image: $image|" "$1")
  grep -qF "image: $image" <<< "$text" || fail "No image of Vault in $1."
  echo "$text"
}
# The Deployment for this test. Its CA publishes neither CRL nor OCSP, so the application must not ask for them.
deployment() {
  manifest manifests/deployment.yaml \
    | kubectl set env --local -f - -c app Providers__vault-a__CertificateRevocationMode=NoCheck -o yaml
}
# Fails unless the pods with this label run the tested image: runs_image <namespace> <name> <containerStatuses|initContainerStatuses>
runs_image() {
  local id
  id=$(kubectl -n "$1" get pods -l "app.kubernetes.io/name=$2" -o jsonpath="{.items[*].status.$3[*].imageID}")
  [[ $id == *"/${image%%:*}@${image##*@}" ]] || fail "$2 runs another image: $id."
}
# Sets the role with these times of the token: role <token_ttl> <token_max_ttl>
role() {
  server vault write auth/kubernetes/role/keyshift-demo \
    bound_service_account_names=keyshift-demo \
    bound_service_account_namespaces=keyshift-demo \
    audience=vault \
    token_policies=keyshift-demo \
    token_ttl="$1" \
    token_max_ttl="$2"
}
pods() { kubectl -n keyshift-demo get pods -o jsonpath='{.items[*].metadata.uid}'; }
one_pod() { [[ $(pods | wc -w) -eq 1 ]]; }

step "Image of the application"
dotnet publish app -c Release --nologo -v quiet -t:PublishContainer -p:ContainerArchiveOutputPath="$work/app.tar.gz"

step "Cluster $cluster"
created=true
kind create cluster --name "$cluster" --image "$node_image" --wait 120s
kind load image-archive "$work/app.tar.gz" --name "$cluster"

step "Test server $image"
kubectl create namespace vault
openssl rand -hex 16 | tr -d '\n' > "$work/root"
kubectl -n vault create secret generic vault-root --from-file=token="$work/root"
# A CA and a server certificate for one day. The keys exist only in the temporary directory and in the test cluster.
openssl ecparam -genkey -name prime256v1 -noout -out "$work/ca.key"
openssl req -x509 -new -key "$work/ca.key" -days 1 -subj "/CN=Keyshift test CA" -out "$work/ca.crt" \
  -addext "keyUsage=critical,keyCertSign"
openssl ecparam -genkey -name prime256v1 -noout -out "$work/tls.key"
openssl req -new -key "$work/tls.key" -subj "/CN=vault.vault.svc" -out "$work/tls.csr"
printf '%s\n' subjectAltName=DNS:vault.vault.svc extendedKeyUsage=serverAuth keyUsage=critical,digitalSignature > "$work/tls.ext"
openssl x509 -req -in "$work/tls.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -days 1 \
  -extfile "$work/tls.ext" -out "$work/tls.crt" 2> /dev/null
kubectl -n vault create secret tls vault-tls --cert="$work/tls.crt" --key="$work/tls.key"
manifest vault/test-server.yaml | kubectl apply -f -
kubectl -n vault rollout status deployment/vault --timeout=300s
runs_image vault vault containerStatuses

server vault secrets enable transit
server vault write transit/keys/profile type=aes256-gcm96 exportable=false allow_plaintext_backup=false > /dev/null
server vault policy write keyshift-demo - < vault/policy.hcl
server vault auth enable kubernetes
server vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc
role 10m 1h

step "Application"
kubectl apply -f manifests/namespace.yaml
kubectl -n keyshift-demo create configmap vault-ca --from-file=ca.crt="$work/ca.crt"
kubectl apply -f manifests/service-account.yaml -f manifests/agent-config.yaml
deployment | kubectl apply -f -
kubectl -n keyshift-demo rollout status deployment/keyshift-demo --timeout=300s
eventually 30 "the application did not encrypt" more_successes_than 0
runs_image keyshift-demo keyshift-demo initContainerStatuses
echo "The application encrypts and decrypts."

step "Files"
[[ $(app stat -c '%a %u %g' /run/keyshift/token) == "640 100 2000" ]] || fail "Unexpected owner or mode of the token file."
app sh -c '! touch /run/keyshift/other 2> /dev/null' || fail "The application can write to the token volume."
agent test -s /var/run/secrets/vault/token || fail "The Agent has no service account token."
app sh -c 'test ! -e /var/run/secrets/vault && test ! -e /var/run/secrets/kubernetes.io && ! grep -q "/secrets/" /proc/mounts' \
  || fail "The application can see a service account token."
echo "The application reads the token file and does not see the service account token."

step "Permissions of the token"
token=$(app cat /run/keyshift/token)
capabilities() { with_token token capabilities "$1" <<< "$token"; }
[[ $(capabilities transit/encrypt/profile) == update && $(capabilities transit/decrypt/profile) == update ]] \
  || fail "The token cannot encrypt and decrypt."
for path in transit/keys/profile transit/rewrap/profile transit/encrypt/other auth/kubernetes/role/keyshift-demo; do
  [[ $(capabilities "$path") == deny ]] || fail "The token has access to $path."
done
echo "In Transit only encrypt and decrypt on one key."

step "Replacement of the token"
# After 60 seconds the token cannot be renewed. The restarted pod logs in with the new times.
role 30s 60s
kubectl -n keyshift-demo rollout restart deployment/keyshift-demo
kubectl -n keyshift-demo rollout status deployment/keyshift-demo --timeout=120s
eventually 60 "the old pod did not stop" one_pod
pod=$(pods)
first=$(app cat /run/keyshift/token)
first_is_rejected() { is_refused with_token token lookup <<< "$first"; }
eventually 120 "the first token is still valid" first_is_rejected
eventually 30 "the token file was not replaced" eval '[[ $(app cat /run/keyshift/token) != "$first" ]]'
with_token token lookup <<< "$(app cat /run/keyshift/token)" > /dev/null || fail "The new token is not valid."
eventually 30 "the application does not work with the new token" more_successes_than $(($(successes) + 5))
[[ $(pods) == "$pod" ]] || fail "The pod was replaced."
restarts=$(kubectl -n keyshift-demo get pods \
  -o jsonpath='{.items[*].status.containerStatuses[*].restartCount}{.items[*].status.initContainerStatuses[*].restartCount}')
[[ $restarts == 00 ]] || fail "A container was restarted: $restarts."
kubectl -n keyshift-demo logs deployment/keyshift-demo -c app > "$work/app.log"
if grep -v '^OK$' "$work/app.log"; then fail "Some operations failed."; fi
echo "The first token expired, $(grep -c '^OK$' "$work/app.log") operations succeeded, none failed, no restarts."

step "Logins that must be refused"
kubectl -n keyshift-demo create token keyshift-demo --audience=vault | login > /dev/null || fail "The correct token was refused."
kubectl -n keyshift-demo create token keyshift-demo | is_refused login || fail "A token for another audience was not refused."
kubectl create serviceaccount keyshift-demo
kubectl create token keyshift-demo --audience=vault | is_refused login || fail "Another namespace was not refused."

kubectl -n keyshift-demo create serviceaccount other
deployment \
  | sed -e 's/serviceAccountName: keyshift-demo/serviceAccountName: other/' -e 's/name: keyshift-demo$/name: other/' \
  | kubectl apply -f -
other_logs() { kubectl -n keyshift-demo logs deployment/other -c vault-agent 2> /dev/null; }
other_is_refused() { other_logs | grep -q 'Code: 403'; }
eventually 60 "the Agent with another service account was not refused" other_is_refused
sleep 5
has_token=$(kubectl -n keyshift-demo exec deployment/other -c vault-agent -- \
  sh -c 'if test -e /run/keyshift/token; then echo yes; else echo no; fi')
[[ $has_token == no ]] || fail "The pod with another service account has a token, or the check did not run: '$has_token'."
state=$(kubectl -n keyshift-demo get pods -l app.kubernetes.io/name=other \
  -o jsonpath='{.items[0].status.containerStatuses[0].state.waiting.reason}')
[[ $state == PodInitializing ]] || fail "The application started without a token: $state."
echo "Another audience, namespace and service account are refused. Without a token the application does not start."

step "All checks passed: $image"
kubectl version
