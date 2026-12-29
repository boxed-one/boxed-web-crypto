<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img src="assets/banner-light.svg" width="100%" alt="Boxed: Don't trust us. Check it. The browser encryption code boxed.one serves, signed and verifiable.">
</picture>

<p align="center">
  <a href="https://github.com/boxed-one/boxed-web-crypto/blob/status/status.json"><img alt="Live site check" src="https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fboxed-one%2Fboxed-web-crypto%2Fstatus%2Fbadge.json&style=flat-square&labelColor=23262e"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-79dbb2?style=flat-square&labelColor=23262e"></a>
  <a href="https://github.com/boxed-one/boxed-web-crypto/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/boxed-one/boxed-web-crypto?style=flat-square&labelColor=23262e&color=79dbb2&label=release"></a>
  <a href="https://github.com/boxed-one/boxed-web-crypto/actions/workflows/test-vectors.yml"><img alt="Test vectors" src="https://img.shields.io/github/actions/workflow/status/boxed-one/boxed-web-crypto/test-vectors.yml?style=flat-square&labelColor=23262e&label=test%20vectors"></a>
</p>

<p align="center">
  <a href="VERIFY.md">Verify</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="THREAT_MODEL.md">Threat model</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="https://boxed.one">boxed.one</a>
</p>

# boxed-web-crypto

The browser encryption code of [Boxed](https://boxed.one), published so you can read it and check it.

Boxed is end-to-end encrypted file storage. Your files and their names are encrypted on your device with keys that Boxed doesn't have. This repository holds the code that does that in the browser, exactly as boxed.one serves it.

Repository: https://github.com/boxed-one/boxed-web-crypto

**Don't trust us. Check it.**

| Document | What's in it |
|---|---|
| [VERIFY.md](VERIFY.md) | Check it yourself, in 1 minute, 10 minutes or an afternoon |
| [SECURITY.md](SECURITY.md) | What the server stores, field by field, and how to report a problem |
| [THREAT_MODEL.md](THREAT_MODEL.md) | What an attacker can and can't do, and the known limits |
| [CHANGELOG.md](CHANGELOG.md) | Security-relevant changes, release by release |
| [CONTRIBUTING.md](CONTRIBUTING.md) | What we accept, and where fixes go |
| [badge.md](badge.md) | A badge that shows the hourly check of the live site |

## Check the live site in one command

```sh
sh verify.sh
```

You need `curl`, `shasum` or `sha256sum`, and `ssh-keygen`. A Node version with no dependencies is `node verify.mjs`.

Success prints `OK n/n match <tag>`.

| Exit code | Meaning |
|---|---|
| 0 | All files match |
| 1 | A file differs or couldn't be fetched |
| 3 | The signature isn't valid |

Each release has a manifest of SHA-256 hashes and a signature on the GitHub release for its tag.

| Release signature | Value |
|---|---|
| Signer | `releases@boxed.one` |
| Namespace | `boxed-web-release` |
| Key fingerprint | `SHA256:hd8jfDLXAojOVqNSH3heSSRbWarhiYRq1mWZ3CUNrmc` |

The manifest is also served at https://boxed.one/.well-known/boxed-manifest.txt and the current tag at https://boxed.one/version.json.

### How verification works

```mermaid
flowchart LR
    site["boxed.one<br/>serves web/js/"] -->|same files| browser["Your browser"]
    key["Release signing key<br/>never on the server"] -->|signs| manifest["Release manifest<br/>SHA-256 per file"]
    manifest --> verify["verify.sh"]
    site -->|fetches the live files| verify
    verify -->|"hashes match:<br/>OK n/n match #lt;tag#gt;"| you["You"]
```

`verify.sh` fetches the manifest and its signature from the GitHub release, checks the signature with `ssh-keygen` against `allowed_signers`, then fetches each file from boxed.one and compares its SHA-256 hash with the signed manifest.

## What leaves the browser

| What | How it leaves |
|---|---|
| File contents | Encrypted in 16 MB pieces with AES-256-GCM, each with its own random IV and its position bound in. Sent to the storage host. |
| File and folder names | Padded and sealed with AES-256-GCM under your name key. |
| Keys | Only in locked form. File keys are locked to public keys (RSA-OAEP, 4096 bit). Your private key is locked with a key made from your encryption password (Argon2id, 64 MB, 3 passes). |
| Passwords | Never. Only a sign-in secret made from your login password, and a signed one-time challenge. |
| Sizes, times, folder shape | Readable by the server. See [THREAT_MODEL.md](THREAT_MODEL.md). |

## Where each key is made

| Key | Made where | Locked by | File |
|---|---|---|---|
| Account key pair (RSA-4096) | In your browser at sign-up | Password key, recovery key, passkeys | `web/js/keys.js` |
| Password key | From your encryption password | (Derived, never stored) | `web/js/keys.js` |
| Login secret | From your login password, a separate Argon2id run and label | (Sent to sign in; Boxed stores a hash) | `web/js/keys.js` |
| File key (AES-256, one per file) | In the browser that uploads | Your public key ("grant") | `web/js/keys.js`, `web/js/chunked-crypto.js` |
| Name key | In your browser | Your public key | `web/js/names.js` |
| Share key | In the owner's browser | Each member's public key, in signed key letters | `web/js/shares.js`, `web/js/share-places.js` |
| Link key | In the browser that makes the link, kept after `#` | Never sent to the server | `web/js/link-keys.js` |
| Folder link key | In the owner's browser when a folder link is made, kept after `#` | The owner's copy: the name key, bound to the folder | `web/js/folder-link-keys.js`, `web/js/folder-links.js` |
| Computer key package | In your browser, when you approve a computer | That computer's public key | `web/js/device-seal.js` |

## File-by-file map

All files in `web/js/` are served by boxed.one unmodified.

<details>
<summary><strong>web/js/</strong>: 25 files plus the Argon2id build</summary>

| File | What it does |
|---|---|
| `web/js/encryption.js` | Base64 and hex helpers, and the HMAC for file integrity |
| `web/js/chunked-crypto.js` | File encryption and decryption in 16 MB pieces |
| `web/js/keys.js` | Password stretching, the account key pair, locking and opening keys, file-key grants and their stamps |
| `web/js/link-keys.js` | Keys and secrets of download links and request links |
| `web/js/folder-link-keys.js` | Sealing a folder link's items and file keys with its link key, and reading the key from the address |
| `web/js/folder-links.js` | Making and updating folder links in the owner's browser: which files it vouches for, and the owner's copy of the link key |
| `web/js/link-preview.js` | The preview on a download link's page: hands the decrypted file once to a sealed-off frame (no network, no access to the page or the key), and checks what the frame may say |
| `web/js/folder-link-landing.js` | The folder link's page: opens the items, builds the folders from what was sealed, and checks each file before and while it's decrypted |
| `web/js/set-links.js` | One link for several picked files and folders: seals exactly what was picked, and refuses an answer from the server about anything else |
| `web/js/set-link-page.js` | The gallery and viewer on that link's page: pictures are made in the browser from the decrypted, checked files |
| `web/js/device-seal.js` | Sealing a key package to a computer that signs in with `boxed login` |
| `web/js/form-seal.js` | Sealing form answers and signatures for the form's owner |
| `web/js/inbox-link-secret.js` | The secret in an Inbox link's address, used to confirm where a file came from |
| `web/js/passkey-unlock.js` | Unlocking with a passkey's WebAuthn PRF secret |
| `web/js/passkeys.js` | Passkey sign-in and setup |
| `web/js/password-check.js` | Strength rules and the breached-password range check (first 5 characters of a SHA-1 hash only) |
| `web/js/names.js` | Name key, sealing and opening names, sealed activity entries |
| `web/js/shares.js` | Share keys, signed member lists, key letters, safety codes |
| `web/js/share-unshare.js` | Stop sharing: re-locks every name a share's key locked with the owner's own key |
| `web/js/share-places.js` | Placing a share in one of your spaces |
| `web/js/places.js` | Place proofs: stamps which key, folder and name go with each of your files, and checks them before anything is shared |
| `web/js/place-review.js` | Lists what couldn't be proven, by name, and proves only what you say yes to |
| `web/js/grant-ack.js` | Confirming where files came from, before they open |
| `web/js/confirm-its-you.js` | Asking for a password before a sensitive action |
| `web/js/signed-out-cleanup.js` | Clearing keys and local records when you sign out |
| `web/js/inactivity-lock.js` | Auto-lock: clears keys from the page after a period away |
| `web/js/html-safe.js` | Making text safe to show in a page |
| `web/js/preview-sandbox.js` | Showing decrypted previews in a sandbox |
| `web/js/vendor/hash-wasm-argon2` | Argon2id as WebAssembly. Third party, MIT licence, with its own licence file |

</details>

<details>
<summary><strong>Other folders</strong>: spec, test vectors, reference SDK, the live check</summary>

| Path | What it is |
|---|---|
| `spec/make-vectors.mjs`, `spec/test-vectors.json` | Known-answer tests for every key, label and format. `node spec/make-vectors.mjs` rebuilds the answers |
| `test-vectors/` | Example encrypted folder package, for checking another implementation |
| `sdk/crypto.js` | A plain reference implementation of the same format |
| `verify.sh`, `verify.mjs`, `allowed_signers` | The live-site check and the public key it trusts |
| `.github/workflows/verify-live.yml` | The hourly public check |

</details>

## Run the known-answer check

```sh
node spec/make-vectors.mjs
git diff --exit-code spec/test-vectors.json
```

The first command rebuilds `spec/test-vectors.json` from fixed inputs and `sdk/crypto.js`, and prints `written`. The second prints nothing and exits 0 when the rebuilt file is identical to the committed one. See [VERIFY.md](VERIFY.md).

## What is not here

The server code and the database layout stay closed. The hosted service funds the product. What is published is the part that decides whether your data can be read.

## How this repository is made

It is a filtered export from a private repository. It is built from an allowlist of files, never by copying folders, and every file goes through a secret scan before it's written. Each release is one squashed commit. The `web/js/` files are byte-identical to what boxed.one serves, and `sh verify.sh` checks that.

Code pull requests aren't accepted yet. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License and name

MIT. See [LICENSE](LICENSE). The Argon2id build in `web/js/vendor/` is third party and has its own MIT licence. The licence covers the code, not the name, logo or domain. See [TRADEMARKS.md](TRADEMARKS.md).

## Found something?

We want the report. See [SECURITY.md](SECURITY.md) and https://boxed.one/.well-known/security.txt.
