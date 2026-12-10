# Security policy

## Status

GhostLink is early software. It has not had an independent security audit, Windows builds are not yet verified, and no release has been signed. Do not rely on it for sensitive communication until these are resolved. See `docs/security.md` for the full list of known limitations.

## Supported versions

Only the current development branch receives security fixes until the first release.

## Reporting a vulnerability

Please report security problems privately, not in a public issue.

- Use GitHub's private vulnerability reporting for this repository, if it is enabled.
- Otherwise, contact the maintainers privately using the contact details on their GitHub profile.

Include:

- A description of the problem and its impact.
- Steps to reproduce, using your own devices or test identities only.
- The GhostLink version or commit, and your Windows and Python versions.

Please do not include real message content, private keys, or identity files in a report. If a key may have been exposed, say so and treat it as compromised.

## Scope

In scope: the GhostLink code in this repository, its handling of keys, certificates, network input, and files, and its user interface where it affects security decisions.

Out of scope: third-party systems and networks you do not own or have explicit permission to test. Testing must be limited to your own GhostLink instances and controlled test devices. Denial-of-service testing against anyone else's device is not permitted.

## Response

We aim to acknowledge reports within 7 days and to agree a disclosure timeline with the reporter. We credit reporters who wish to be credited.
