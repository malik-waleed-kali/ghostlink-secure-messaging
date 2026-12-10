# Threat model

This document lists what GhostLink is designed to resist, what it does not protect against, and what the user must do. It describes the code as it is now, not as it is intended to be.

## Assets

- **Message content** in transit and, when history is enabled, at rest.
- **The private identity key** on each device.
- **The trust store**: which fingerprints are trusted, and their display names.
- **Received files**, before and after they are saved.
- **The fact of communication**: who talks to whom and when. This is metadata, and it is not hidden.

## Adversaries and what GhostLink does

### A passive observer on the same network

Can see that devices are connecting, to which addresses and ports, when, and roughly how much data moves. **Not protected**: this metadata is visible.
Message content is protected by TLS 1.3 and cannot be read.

### An active attacker who can inject or alter packets

Any alteration of a TLS record ends the session. The Security Lab tests this with a byte flip in transit.
The attacker cannot impersonate a trusted contact without that contact's private key.

### An attacker who can connect to the listening port

The listener refuses any client whose certificate is not in the trust store, during the handshake. A plain non-TLS client gets no application data. **Residual risk**: the port is visible and accepts TLS handshakes from anyone. Each handshake costs the listener some work, so a flood of connections can degrade the app. There is no rate limiting.

### An attacker who impersonates a device during pairing

This is the main residual risk of the pairing step. Pairing trusts whatever certificate appears during the window, so an attacker who can reach the window at the same moment could try to be the device you meant to pair with. The defense is the code comparison: both users must read the same code on both screens before accepting. **The defense depends on the user actually comparing the codes.** If a user accepts without comparing, the protection is gone.

### A malicious contact

A trusted contact can send any well-formed message and any file within the size limit. GhostLink limits what this can do:

- Messages are plain text. They are not rendered as HTML, and control characters are rejected.
- Files are quarantined, hash-checked, given a safe name, placed in the downloads folder without overwriting, and marked with the Mark of the Web on Windows. GhostLink never opens or runs a received file.

**Residual risk**: a trusted contact can still send a malicious file, and the user may open it. Windows warns before running files marked as downloaded, but that warning is not a guarantee.

### Someone with access to the device

If an attacker can read the user's files and knows the passphrase, they can open the identity. On Windows, the key is protected by DPAPI, which ties it to the user account on that machine, so copying the file elsewhere does not help. A passphrase-sealed key can be copied and opened by anyone who knows the passphrase. **Residual risk**: while GhostLink is running, the decrypted key and plaintext messages are in process memory. Python cannot guarantee that these are erased.

### Malformed or hostile input from the network

Frames are size-limited before they are read. Schemas are strict. Replayed or out-of-order sequence numbers end the session. The Security Lab covers these cases.

### Supply-chain compromise

Dependencies are pinned in `requirements.txt` and scanned with `pip-audit`. Releases are not yet signed (see the limitations below).

## Not defended

- **Traffic analysis.** Timing, sizes, and endpoints are visible. Padding and cover traffic are not implemented.
- **Compromised endpoints.** If the device is compromised (malware, a keylogger, an unlocked session), GhostLink cannot protect messages.
- **Denial of service.** There is no rate limiting or connection cap.
- **Coercion or a user who shares the identity passphrase.**
- **Forensic recovery of deleted data.** Deleting a file does not reliably erase it from disk. Partial transfers are removed with a plain delete, not overwritten. The identity key file is overwritten with random bytes before deletion, but that is also best effort on modern storage.
- **Screen capture and clipboard exposure.** The copy button puts the identity code on the clipboard. Other applications can read it.
- **Recovery.** A lost passphrase or an erased identity cannot be recovered. Contacts must pair again.

## User responsibilities

- Compare the pairing code on both screens, every time, before accepting.
- Use a long passphrase, and keep it somewhere safe.
- Accept only files you expected. Scan them with your own antivirus before opening.
- Treat the identity code as public, but compare it only in person or by reading it aloud.
- Keep Windows and your antivirus up to date.
