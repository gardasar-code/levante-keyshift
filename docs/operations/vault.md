[Русский](vault.ru.md) | **English**

# Vault and OpenBao setup

Tested with HashiCorp Vault 2.2.2 and OpenBao 2.7.4.

## Key

```bash
vault secrets enable transit
vault write transit/keys/profile type=aes256-gcm96 exportable=false allow_plaintext_backup=false
```

## Permissions

The application needs only two operations on its own key:

```hcl
path "transit/encrypt/profile" { capabilities = ["update"] }
path "transit/decrypt/profile" { capabilities = ["update"] }
```

Do not grant `create`: with it, `encrypt` silently creates a key if the name has a typo.

The migration job runs under a separate role with `EnableRewrap = true`. Its permissions depend on `ContextBinding`:

| Binding | Migration role permissions | How the wrapping is updated |
|---|---|---|
| `true` | `encrypt` and `decrypt` | The data key is briefly exposed in the job's memory |
| `false` | `rewrap` | On the server; the data key never leaves it |

This is for rotation of the same key. If one provider has keys both with and without binding, the role also needs `decrypt` on the
keys without binding. To move records to another key, grant `decrypt` on the old key, `encrypt` and `decrypt` on the new one:
the SDK verifies the new wrapping before returning the result.

Server-side `rewrap` does not accept `associated_data`, so it is impossible for keys with binding
([ADR-013](../architecture/decisions/adr-013-wrap-context-binding.md)).

## Token

The SDK does not log in. Vault Agent writes the token to a file; the SDK reads it and picks up a replacement without a restart. The file must be
accessible only to the application user. Replace it atomically, via rename: the Agent file sink does exactly that.

Example Agent with AppRole. The Aspire test environment is configured the same way; HashiCorp Vault and OpenBao were tested on it:

```hcl
vault {
  address = "https://vault.example.invalid:8200"
  ca_cert = "/etc/vault-agent/ca.crt"
}

auto_auth {
  method "approle" {
    config = {
      role_id_file_path   = "/etc/vault-agent/role-id"
      secret_id_file_path = "/etc/vault-agent/secret-id"
    }
  }

  sink "file" {
    config = {
      path = "/vault/secrets/token"
      mode = 0640
    }
  }
}
```

When the token expires, Agent logs in again and writes a new token. The SDK checks the file every
`TokenRefreshInterval`, and after a 403 response re-reads it immediately, so an operation that coincides with a token change is not
lost.

## TLS

The address is accepted only with `https`. A custom CA is set in `CaCertificateFile`: trust is then built only
on it, and the system store is not used. The connection is rejected before the token is sent if the certificate was issued by another
CA, has expired or was issued for a different name.

The server must send its intermediate certificates, or they must be in the trusted store: the SDK never downloads them. Otherwise
whoever intercepts the connection could make the application host send a request to an address from their certificate.

Revocation is checked by default, with and without `CaCertificateFile`. The connection is refused with `ProviderUnavailable`
both when a certificate is revoked and when its status cannot be determined: the CA publishes neither CRL nor OCSP, or they are
unreachable from the application host. CRL and OCSP usually need outgoing HTTP. If your CA does not publish them, turn the check
off explicitly:

```json
{ "CertificateRevocationMode": "NoCheck" }
```

A revoked certificate is then accepted until it expires, so issue short-lived ones. On macOS .NET checks revocation only through
OCSP: a certificate that has only a CRL is refused there.

### Client certificate

If the server requires one (`tls_require_and_verify_client_cert`), set both files. Vault Agent and cert-manager write them in this
form:

```json
{
  "ClientCertificateFile": "/run/tls/tls.crt",
  "ClientCertificateKeyFile": "/run/tls/tls.key"
}
```

- The certificate file may also contain intermediates; they are sent to the server.
- The key must not be encrypted. Make it readable only by the application user.
- The files are checked once per `TokenRefreshInterval`. After a change new requests use new connections, and running ones finish on
  the old ones. If the new files are missing or do not match each other, the previous pair stays in use: watch the expiry date and
  the [`keyshift.vault.reloads`](../reference/telemetry.md) metric.
- The certificate only opens the connection. The token is still required: the SDK does not log in with the certificate.

## Namespaces

`Namespace` is passed in the `X-Vault-Namespace` header. A nested namespace is specified by its full path, for example
`team-a/payments`; a trailing `/` is allowed. The key and the token must belong to this namespace: without the header, a key from the
namespace is unavailable (`KeyUnavailable`). Tested on OpenBao. In HashiCorp Vault, namespaces exist only in Enterprise,
where the SDK has not been tested.

Each registered provider has its own HTTP connections, token and TLS trust.
