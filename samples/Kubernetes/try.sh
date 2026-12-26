#!/usr/bin/env bash
# Tries the manifests in a temporary kind cluster with a test Vault or OpenBao, then deletes the cluster.
# Needs Docker, kind, kubectl and the .NET SDK. ~/.kube/config is not used. It is not a part of CI.
# Usage: samples/Kubernetes/try.sh [vault|openbao]    KEEP=1 leaves the cluster running.
set -euo pipefail
cd "$(dirname "$0")"

node_image=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
vault_image=hashicorp/vault:2.2.2
case "${1:-vault}" in
  vault) image="$vault_image" ;;
  # The OpenBao image also has the command vault, so the manifests differ only in the image.
  openbao) image=openbao/openbao:2.7.4 ;;
  *) echo "Usage: $0 [vault|openbao]" >&2; exit 2 ;;
esac

work=$(mktemp -d)
cluster="keyshift-$(openssl rand -hex 4)"
export KUBECONFIG="$work/kubeconfig"
created=false

finish() {
  local status=$?
  if [[ $status -ne 0 && $created == true ]]; then
    echo "FAILED. State of the cluster:" >&2
    kubectl get pods -A >&2 || true
    kubectl -n vault logs deployment/vault --tail=30 >&2 || true
    kubectl -n keyshift-demo logs deployment/keyshift-demo --all-containers --tail=30 >&2 || true
  fi
  if [[ $created == true && "${KEEP:-}" == 1 ]]; then
    echo "The cluster is left: export KUBECONFIG=$KUBECONFIG; to delete it: kind delete cluster --name $cluster"
    return
  fi
  if [[ $created == true ]]; then kind delete cluster --name "$cluster"; fi
  rm -r "$work"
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
manifest() { sed "s|image: $vault_image|image: $image|" "$1"; }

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

server vault secrets enable transit
server vault write transit/keys/profile type=aes256-gcm96 exportable=false allow_plaintext_backup=false > /dev/null
server vault policy write keyshift-demo - < vault/policy.hcl
server vault auth enable kubernetes
server vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc
# The times are short to see the replacement: after 60 seconds the token cannot be renewed.
server vault write auth/kubernetes/role/keyshift-demo \
  bound_service_account_names=keyshift-demo \
  bound_service_account_namespaces=keyshift-demo \
  audience=vault \
  token_policies=keyshift-demo \
  token_ttl=30s \
  token_max_ttl=60s

step "Application"
kubectl apply -f manifests/namespace.yaml
kubectl -n keyshift-demo create configmap vault-ca --from-file=ca.crt="$work/ca.crt"
for file in service-account agent-config deployment; do manifest "manifests/$file.yaml" | kubectl apply -f -; done
kubectl -n keyshift-demo rollout status deployment/keyshift-demo --timeout=300s
eventually 30 "the application did not encrypt" more_successes_than 0
pod=$(kubectl -n keyshift-demo get pods -o jsonpath='{.items[*].metadata.uid}')
echo "The application encrypts and decrypts."

step "Files"
[[ $(app stat -c '%a %u %g' /run/keyshift/token) == "640 100 2000" ]] || fail "Unexpected owner or mode of the token file."
app sh -c '! touch /run/keyshift/other 2> /dev/null' || fail "The application can write to the token volume."
agent test -s /var/run/secrets/vault/token || fail "The Agent has no service account token."
app sh -c 'test ! -e /var/run/secrets/vault && test ! -e /var/run/secrets/kubernetes.io && ! grep -q "/secrets/" /proc/mounts' \
  || fail "The application can see a service account token."
echo "The application reads the token file and does not see the service account token."

step "Permissions of the token"
first=$(app cat /run/keyshift/token)
capabilities() { with_token token capabilities "$1" <<< "$first"; }
[[ $(capabilities transit/encrypt/profile) == update && $(capabilities transit/decrypt/profile) == update ]] \
  || fail "The token cannot encrypt and decrypt."
for path in transit/keys/profile transit/rewrap/profile transit/encrypt/other auth/kubernetes/role/keyshift-demo; do
  [[ $(capabilities "$path") == deny ]] || fail "The token has access to $path."
done
echo "Only encrypt and decrypt on one key."

step "Replacement of the token"
first_is_rejected() { is_refused with_token token lookup <<< "$first"; }
eventually 120 "the first token is still valid" first_is_rejected
eventually 30 "the token file was not replaced" eval '[[ $(app cat /run/keyshift/token) != "$first" ]]'
with_token token lookup <<< "$(app cat /run/keyshift/token)" > /dev/null || fail "The new token is not valid."
eventually 30 "the application does not work with the new token" more_successes_than $(($(successes) + 5))
[[ $(kubectl -n keyshift-demo get pods -o jsonpath='{.items[*].metadata.uid}') == "$pod" ]] || fail "The pod was replaced."
restarts=$(kubectl -n keyshift-demo get pods \
  -o jsonpath='{.items[*].status.containerStatuses[*].restartCount}{.items[*].status.initContainerStatuses[*].restartCount}')
[[ $restarts == 00 ]] || fail "A container was restarted: $restarts."
if kubectl -n keyshift-demo logs deployment/keyshift-demo -c app | grep -v '^OK$'; then fail "Some operations failed."; fi
echo "The first token expired, $(successes) operations succeeded, none failed, no restarts."

step "Logins that must be refused"
kubectl -n keyshift-demo create token keyshift-demo --audience=vault | login > /dev/null || fail "The correct token was refused."
kubectl -n keyshift-demo create token keyshift-demo | is_refused login || fail "A token for another audience was not refused."
kubectl create serviceaccount keyshift-demo
kubectl create token keyshift-demo --audience=vault | is_refused login || fail "Another namespace was not refused."

kubectl -n keyshift-demo create serviceaccount other
manifest manifests/deployment.yaml \
  | sed -e 's/serviceAccountName: keyshift-demo/serviceAccountName: other/' -e 's/name: keyshift-demo$/name: other/' \
  | kubectl apply -f -
other_logs() { kubectl -n keyshift-demo logs deployment/other -c vault-agent 2> /dev/null; }
other_is_refused() { other_logs | grep -q 'Code: 403'; }
eventually 60 "the Agent with another service account was not refused" other_is_refused
sleep 5
if kubectl -n keyshift-demo exec deployment/other -c vault-agent -- test -e /run/keyshift/token; then
  fail "The pod with another service account got a token."
fi
state=$(kubectl -n keyshift-demo get pods -l app.kubernetes.io/name=other \
  -o jsonpath='{.items[0].status.containerStatuses[0].state.waiting.reason}')
[[ $state == PodInitializing ]] || fail "The application started without a token: $state."
echo "Another audience, namespace and service account are refused. Without a token the application does not start."

step "All checks passed: $image"
kubectl version
