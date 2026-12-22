# Security policy

## Supported versions

Prufyx is a public beta. Builds are published as pre-releases on the
[releases page](https://github.com/prufyx/prufyx/releases). Security fixes are
provided for the latest published beta when practical; earlier betas are
unsupported.

| Version | Supported |
| --- | --- |
| Latest published beta | Yes, when practical |
| Earlier betas | No |
| A build from the main branch | No published support commitment |

Release archives and packages carry a GitHub build provenance attestation.
They are not signed by a maintainer.

## Report a vulnerability privately

Use either private channel:

- open a private security advisory in the
  [GitHub repository](https://github.com/prufyx/prufyx/security/advisories/new);
- email [hello@prufyx.com](mailto:hello@prufyx.com).

Include the affected version or commit, impact, and a minimal reproduction.
Do not open a public issue. Do not send credentials, Kubernetes Secrets,
production snapshots, raw customer objects, or other sensitive data. The
maintainer will arrange a safer transfer method if more evidence is needed.

The project does not promise a response-time or remediation SLA during the beta.
Spas Atanasov will coordinate disclosure after the impact and fix are
understood.

Examples, synthetic fixtures, documentation, roadmap items, and scoped
`PASS` results are not production security controls or whole-upgrade safety
claims.


## Key management

[Key management](cli/docs/key-management.md) lists every signing key and
pinned digest the code defines, where each public part is pinned, and the
rotation, loss and compromise procedures. The root of the official knowledge
feed is pinned in the build. No release-signing key and no release trust root
is pinned in this repository today.
