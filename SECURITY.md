# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability
reporting: <https://github.com/Vish-2101/bastion/security/advisories/new>
(**Security → Report a vulnerability** on this repository). Do not open a
public issue.

Include what you found, how to reproduce it, and the impact you expect. You
will get an acknowledgement within 7 days and a fix or a plan within 30 days
for confirmed issues. Credit is given in the release notes unless you prefer
otherwise.

## Scope

In scope: this repository's code, the container image, and the reference
deployment in `deploy/`.

The public demo deliberately lets anyone crash or partition a node and write
to a private playground. Using those features as designed is not a
vulnerability. Breaking their limits is: affecting more than one node at a
time, reaching another visitor's playground, writing to demo or tenant data,
or exceeding the quotas. Please do not run load tests or denial-of-service
attacks against a live demo.

## Supported versions

Only the latest release receives security fixes.

## Verifying releases

Release images are signed with Sigstore (keyless) and carry SLSA build
provenance and an SBOM; release binaries carry provenance attestations and
SHA-256 checksums:

```sh
gh attestation verify oci://ghcr.io/Vish-2101/bastion:1.0.0 --owner Vish-2101
gh attestation verify bastion-v1.0.0-linux-amd64 --owner Vish-2101
```

## Design

How Bastion defends itself, and what it does not defend against, is described
in the [threat model](docs/threat-model.md) and the
[control checklist](docs/security-checklist.md).
