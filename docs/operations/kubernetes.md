[Русский](kubernetes.ru.md) | **English**

# Kubernetes with Vault Agent

Vault Agent runs in the same pod as the application. It logs in to Vault with the token of the Kubernetes service account and writes
the Vault token to a volume in memory. The application reads the token from there and never sees the service account token.

The complete example is in [`samples/Kubernetes`](../../samples/Kubernetes/manifests/deployment.yaml). This page explains its parts.

## Vault

The key and the policy are the same as in [Vault and OpenBao setup](vault.md). The login:

```bash
vault auth enable kubernetes
vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc
vault write auth/kubernetes/role/keyshift-demo \
  bound_service_account_names=keyshift-demo \
  bound_service_account_namespaces=keyshift-demo \
  audience=vault \
  token_policies=keyshift-demo \
  token_ttl=10m \
  token_max_ttl=1h
```

- This configuration is for Vault inside the same cluster. Its own service account needs the cluster role `system:auth-delegator`:
  Vault asks the cluster whether the token of the application is valid. Vault outside the cluster was not tried.
- The role names one service account, one namespace and one audience. Any other token gets 403.
- Keep `token_ttl` short. If the Vault token is revoked early, Agent notices this only at the next renewal, which is after about two
  thirds of `token_ttl`. Until then the application gets `KeyUnavailable`.
- Vault also adds its own policy `default` to the token. Agent uses it to renew the token.

## Pod

Agent is a sidecar: an init container with `restartPolicy: Always`. Such containers are enabled by default since Kubernetes 1.29. It
starts before the application and stops after it. The application starts only when the token is written:

```yaml
initContainers:
  - name: vault-agent
    image: hashicorp/vault:2.2.2
    restartPolicy: Always
    command: ["vault", "agent", "-config=/etc/vault-agent/agent.hcl"]
    startupProbe:
      exec:
        command: ["test", "-s", "/run/keyshift/token"]
      periodSeconds: 1
      failureThreshold: 60
```

### Service account token

Automatic mounting is off (`automountServiceAccountToken: false`). A separate token is issued for the audience `vault` for 10
minutes, and only the Agent container mounts it. The kubelet replaces the file in time, and Agent reads it again at each login:

```yaml
volumes:
  - name: service-account-token
    projected:
      sources:
        - serviceAccountToken:
            path: token
            audience: vault
            expirationSeconds: 600
```

### Vault token

```yaml
volumes:
  - name: vault-token
    emptyDir:
      medium: Memory
      sizeLimit: 1Mi
```

The volume is in memory, so the token is not written to the disk of the node. The application mounts it with `readOnly: true`.

Agent and the application run as different users, and the file has mode `0640`. So the application reads it through a shared group:

```yaml
securityContext:
  fsGroup: 2000          # of the pod: both containers are in this group
# of the Agent container
  runAsUser: 100
  runAsGroup: 2000       # the same as fsGroup
```

**`runAsGroup` of Agent must be equal to `fsGroup`.** Agent gives the file to its own main group, although the volume belongs to
`fsGroup`. With `runAsGroup: 1000` the file was `100:1000`, and the application could not read it: `ProviderUnavailable`.

### CA certificate

The CA is not a secret, so it is in a ConfigMap. Both Agent and the application mount it:

```bash
kubectl -n keyshift-demo create configmap vault-ca --from-file=ca.crt
```

The SDK reads this file once at startup. Before the CA is replaced, put both the old and the new certificate into the ConfigMap and
restart the pods: `kubectl rollout restart`.

The example turns the revocation check off, because its test CA publishes neither CRL nor OCSP. If your CA does, remove
`CertificateRevocationMode` ([TLS](vault.md#tls)).

### Restrictions

Both containers run without root, with a read-only file system, without capabilities and privilege escalation, with the seccomp
profile `RuntimeDefault`. The namespace has the label `pod-security.kubernetes.io/enforce: restricted`: the cluster refuses a pod that
asks for more.

## If something is wrong

| Cause | What is visible |
|---|---|
| Wrong role, service account, namespace or audience | The pod stays in `Init:0/1` or `PodInitializing`, the application does not start. The reason is in the log of `vault-agent`: `invalid role name` with code 400 or `Code: 403`. Every 60 seconds the probe restarts Agent |
| No ConfigMap with the CA | The pod stays in `Init:0/1`, event `FailedMount` |
| Wrong `CaCertificateFile` | The application stops at startup with `LKS5406` |
| Wrong `TokenFile` or no permission to read it | The application starts, each operation fails with `LKS3002 ProviderUnavailable` |
| The Vault token was revoked | `LKS3001 KeyUnavailable` until Agent logs in again, then the operations succeed without a restart |

```bash
kubectl -n keyshift-demo logs deployment/keyshift-demo -c vault-agent
```

## What was tried

`samples/Kubernetes/try.sh` creates a temporary [kind](https://kind.sigs.k8s.io) cluster with a test server, applies the manifests, checks
them and deletes the cluster. It needs Docker, kind, kubectl and the .NET SDK, and does not use `~/.kube/config`. With the argument
`openbao` it does the same with OpenBao: only the image differs, because the OpenBao image also has the command `vault`.

| Component | Version |
|---|---|
| kind | 0.33.0 |
| Kubernetes | 1.37.0, arm64 |
| HashiCorp Vault, server and Agent | 2.2.2 |
| OpenBao, server and Agent | 2.7.4 |
| .NET in the image of the application | 10.0.16 |

Checked on 26 December 2026 with both servers:

- The application encrypts and decrypts. The Vault token is allowed only `encrypt` and `decrypt` on one key.
- With `token_max_ttl=60s` the token was replaced and the old one expired. No operation failed, no container was restarted.
- The application container has no service account token and cannot write to the token volume.
- A login with another audience, namespace or service account is refused. The application in a pod with another service account does
  not start.

With Vault the pod also worked for 14 minutes: the kubelet replaced the service account token, which lives for 10 minutes, and Agent
kept logging in. The table of failures was checked by hand with Vault only, except for another service account.

**Not checked:** managed clusters (EKS, GKE, AKS), OpenShift, x64 and Windows nodes, Vault outside the cluster, Vault Enterprise
namespaces, network policies, Vault Agent Injector, Vault Secrets Operator.
