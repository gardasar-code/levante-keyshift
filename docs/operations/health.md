[Русский](health.ru.md) | **English**

# Health check of the KMS

The SDK does not call the KMS at startup. A missing key, a wrong token or a closed network show up only on the first operation.
A health check finds them before the application gets traffic.

The recipe is an ordinary ASP.NET Core health check. It encrypts and decrypts a few bytes through `IEnvelopeEncryptor`, so it takes
the same path as the data: policy, token, permissions, key. The code is in the
[web sample](../../samples/Samples.WebDemo/README.md), in `KmsHealthCheck.cs`; copy it from there. It is not part of the packages.

## Policy

Give the check a purpose of its own. Its records then cannot be confused with the data, and its policy needs no real tenant:

```json
{
  "Purpose": "health.kms",
  "MaxPlaintextSize": 64,
  "Write": { "ProviderId": "vault-a", "KeyId": "profile-key" }
}
```

> **Keep `Write` the same as in the policy of the data.** The check sees only its own route. When you switch the write route of
> the data, switch this one too, otherwise the check watches the old KMS.

If `KeyId` contains `{tenant}`, the check uses the key of its own constant tenant: create that key, or give the check a route
without the marker. In both cases it does not check the keys of the real tenants.

## Registration

```json
"KmsHealth": {
  "Purposes": [ "health.kms" ],
  "CacheDuration": "00:00:30",
  "FailureCacheDuration": "00:00:05",
  "OverloadTolerance": "00:01:00",
  "Timeout": "00:00:03"
}
```

`Purposes` are the purposes to check. Without them the check refuses to work: it would be green without the KMS.

```csharp
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddOptions<KmsHealthOptions>()
    .BindConfiguration("KmsHealth")
    .Validate(static x => x.Purposes.Count > 0 && x.OverloadTolerance > x.CacheDuration && x.Timeout > TimeSpan.Zero)
    .ValidateOnStart();
builder.Services.AddSingleton<KmsHealthCheck>();
builder.Services.AddHealthChecks().AddCheck<KmsHealthCheck>("kms", tags: ["ready"]);

app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = static _ => false }).AllowAnonymous();
app.MapHealthChecks("/health/ready", new HealthCheckOptions { Predicate = static x => x.Tags.Contains("ready") })
    .AllowAnonymous();
```

- **Readiness, not liveness.** A restart does not repair the KMS. If liveness depended on it, one outage of the KMS would restart
  all instances again and again.
- **No details in the response.** The default response is one word: `Healthy`, `Degraded` or `Unhealthy`. The reason goes to the
  log. Do not add a response writer that prints descriptions or exceptions: an exception may contain the address of the KMS.

## Cost

One run makes two KMS calls: `encrypt` and `decrypt`. If they fail temporarily, the SDK also repeats them, up to `MaxRetries` times each.

- **All probes share one run and its result.** A probe that disconnects does not start another run. So the endpoint cannot be used to
  load the KMS.
- **`CacheDuration`**, 30 seconds in the sample, is how long a success is reused. An instance makes at most two successful runs per
  minute; multiply by the number of instances. A longer time means fewer calls, but a failure is noticed later: by up to
  `CacheDuration` plus the period of the probe.
- **`FailureCacheDuration`**, 5 seconds in the sample, is how long a failure is reused.
- **`Timeout`** limits one run, 3 seconds in the sample. The timeout of the probe must be longer. In Kubernetes `timeoutSeconds`
  is 1 by default, so set it.

> **`FailureCacheDuration` must be shorter than the period of the probe.** A probe gives up after several failures in a row, by
> default three with a period of 10 seconds in Kubernetes. If a failure were reused for 30 seconds, a single short one would be
> counted three times and take the instance out. With 5 seconds every probe after a failure makes a new run, so three failures are
> three real ones.

A full queue of the adapter (`Overloaded`) does not make the instance unready at once: the KMS was not asked, and if the busiest
instance left after a short peak, the others would get its load too. But a KMS that hangs also fills the queue. So the check
believes the last success only for `OverloadTolerance`, 1 minute in the sample (it must be longer than `CacheDuration`); then the instance becomes unready. The metric `keyshift.vault.overloads` shows such an overload. When the queue is only long, the
run may still exceed `Timeout` and fail.

## Routes that are only read

A write does not check them. During a [migration](migration.md) the old KMS is such a route: the check is green, but old records
may be unreadable.

- **The token may still encrypt with the old key.** This is so while a rollback is possible. Add a policy whose `Write` is the old
  route, for example `health.old`, and add it to `KmsHealth:Purposes`. Each purpose costs two more calls. Remove it together with
  the route, before you revoke the permissions.
- **The token may only decrypt.** Keep one envelope that was made while the route was the write one, and decrypt it in the check. This
  costs one call. The sample does not have such a check.

Decide whether a lost read route must take the instance out of balancing. If most requests do not need it, an alert is better.

## When the KMS is down for everyone

All instances usually use the same KMS, so an outage makes **all of them** unready at the same time. The balancer then has nowhere to
send requests, including those that do not need the KMS.

- If the application is useless without the KMS, this is right: clients get a quick refusal.
- Otherwise keep the KMS out of readiness. Register the check with `failureStatus: HealthStatus.Degraded`: the endpoint
  answers `200` with the word `Degraded`, and monitoring can alert on it. Or give the check another tag and an endpoint of its own.
  Requests that need the KMS get `503` from the application meanwhile.

The check does not replace the metrics: it sees one key and no real records. See [alerts](../reference/telemetry.md#alerts).

## What was tested

- With real servers: the check becomes unhealthy when the token loses `decrypt` on Vault 2.2.2 or OpenBao 2.7.4, and healthy again when it
  gets it back (Vault only). It becomes unhealthy when the connection is refused. Liveness does not change.
- With a fake encryptor: a KMS that accepts the request and never answers, sharing one run, both cache times, a short and a long
  `Overloaded`, and `Degraded`.
- The probes of Kubernetes were not tested.
