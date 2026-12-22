# Private setup

Create ~/.config/f5xc/demo.json outside any repository with owner-only permissions. Replace the sample tenant label with the actual F5 console label. Use a separate alias and file for each tenant. Limit access to the named namespaces. An empty array permits all namespaces available to the token.

```json
{"host":"demo.console.ves.volterra.io","namespaces":["system","shop"]}
```

Use a dedicated least-privilege token where available. In a trusted local terminal run the following command and enter it at the hidden prompt. The helper refuses to overwrite an existing entry. For rotation remove the old entry in the OS credential manager under service f5xc/HOST and account ALIAS, then enroll again. Revoke expired or compromised credentials at F5.

```sh
uv run --no-config --script ~/.agents/skills/f5xc/scripts/f5xc.py --profile demo enroll
```

Use macOS Keychain, Windows Credential Locker or an unlocked Linux Secret Service session. No plaintext fallback is supported. A project may contain a private .f5xc-profile file containing only the alias. Keep this file out of Git. A local alias is a selection hint, never permission to access a tenant.

# Read examples

The examples use a shell function for the installed helper. On Windows invoke uv with the absolute script path.

```sh
f5xc_demo() {
  uv run --no-config --script ~/.agents/skills/f5xc/scripts/f5xc.py --profile demo "$@"
}
f5xc_demo list system dns-zone
f5xc_demo get system dns-zone example.org
f5xc_demo get system rrset www --zone example.org --group default --rtype A
f5xc_demo list shop http-load-balancer
f5xc_demo get shop http-load-balancer storefront
f5xc_demo get shop app-firewall storefront-waf
f5xc_demo events shop storefront --minutes 15
f5xc_demo logs shop storefront --minutes 15
f5xc_demo metrics shop storefront --minutes 30
```

Run get --help for the complete resource list. Use the zone to enumerate record sets. For DNSSEC, inspect primary.dnssec_mode and review the parent zone DS records before a change. For NS delegation use the exact child owner and complete NS set. The helper manages configuration objects, not key export or registrar APIs. Namespace, api-group and service-policy-set are read-only. For unrestricted profiles, list system namespace enumerates available namespaces.

Monitoring covers the last 1–60 whole minutes for one application namespace and HTTP load balancer. Records are capped at 100. A correlation value is a shortened hash of the request ID. Metrics count recorded access logs per minute. Sampling, gaps and delayed ingestion can affect counts.

# Preview and apply

For create supply a JSON spec without metadata. For update supply a partial spec. Objects merge recursively, arrays replace in full and null removes a field. For rrset use the inner rrset instead of spec. Use the F5 [API reference](https://docs.cloud.f5.com/docs-v2/api) for mutually exclusive fields and defaults. Example TTL-only update with a local ttl.json containing `{"ttl":600}`:

```sh
f5xc_demo update system rrset www --zone example.org --group default --rtype A --file ttl.json --impact 'www.example.org may remain cached for 10 minutes'
```

Changing multiple A values requires the full desired list. Removing existing values requires --replace-values. Check the record name inside the record matches the command. Delete takes no file. All three actions require --impact and preview by default. Only after the exact diff has been approved and direct ownership confirmed, append --direct --approve followed by the preview digest.

Never pass private keys or secret material. Use existing certificate and secret references where safe. If the helper cannot safely show a diff, use the owning secure workflow. Readback verifies submitted configuration, not propagation. A final read reduces concurrent edit risk but cannot make a remote write atomic.

## Add an HTTP hostname

Use an existing domain as the routing template. Specify the expected custom route by name if present. Review the [load balancer](https://docs.cloud.f5.com/docs-v2/api/views-http-loadbalancer) and [route](https://docs.f5.com/api/distributed-cloud/route/) schemas.

```sh
f5xc_demo add-hostname shop storefront --source www.example.org --hostname store.example.org --route storefront-route --impact 'Serve the storefront on store.example.org'
```

- Use lower-case ASCII DNS names without wildcards, trailing dots or ports. Confirm public DNS ownership, domain uniqueness, TLS coverage and origin behavior separately. The helper does not provision certificates or DNS records.
- Supported shapes are a load balancer without routes or one enabled same-namespace custom route with one route entry. Host-independent matches need no edit. Each Host or :authority alternative must use an exact value or a fully anchored literal with escaped dots. The helper copies the source match for each supported variant (bare or :443), changing only the host predicate to exact. Equivalent existing exact alternatives are skipped. Mixed host-independent and host-specific matches, conflicting alternatives, recognized sensitive values and masks stop the workflow. Use the owning workflow if replacement forms are incomplete.
- Check every consumer of a shared route and confirm ownership before approving. The preview summarizes predicates without exposing unrelated values. For a route change the helper reports counts by kind and whether the selected load balancer and its expected virtual host appear in the same tenant and namespace. This pair alone does not trigger a shared-route warning. Empty or indirect references do not establish exclusive use. The digest covers both replacement forms and the sorted consumer references, which are rechecked before the route write. After approval, repeat the same command with `--direct --approve DIGEST`.
- Writes are sequential. The helper verifies the route before adding the domain and checks both forms afterward. On failure inspect both resources. If only the route succeeded, obtain a fresh preview and approval for the remaining change. To roll back, restore the previous load balancer and then the prior route through the owning workflow with separate review and approval.
- For delayed readback repeat the original preview command with the identical impact text and `--verify DIGEST --added-matches N`. Use the original digest and the number of appended route matches shown in the preview (0, 1 or 2). Omit both write flags. This GET-only check reconstructs the plan in memory and requires an exact match. If the additions reproduce and removing exactly three empty server-recorded options from both in-memory forms reproduces the approval digest, the helper names those unapproved options. Strict verification still fails. This comparison does not establish their effect or origin. Inspect the current state before any further action.
- For an exact readback mismatch, optionally include `--audit-at YYYY-MM-DDTHH:MM:SSZ` with the verification flags. This adds one read-only audit POST for the selected load balancer's PUT within 30 seconds either side of the timestamp. F5 returns full records. The summary reports diff counts and a structural view of up to 45 lines. Only known schema keys, punctuation, target and prior domain markers, and numbered value types appear. Matching numbers indicate identical tokens within this response. The standalone addition check allows a preceding JSON comma change. This evidence cannot establish full equality and verification still exits unsuccessfully.
