# boxed-web-crypto

The browser encryption code of [Boxed](https://boxed.one), published so you can read it and check it.

Boxed is end-to-end encrypted file storage. Your files and their names are encrypted on your device with keys that Boxed doesn't have. This repository holds the code that does that in the browser, exactly as boxed.one serves it.

Repository: https://github.com/boxed-one/boxed-web-crypto

**Don't trust us. Check it.**

- [VERIFY.md](VERIFY.md): check it yourself, in 1 minute, 10 minutes or an afternoon.
- [SECURITY.md](SECURITY.md): what the server stores, field by field, and how to report a problem.
- [THREAT_MODEL.md](THREAT_MODEL.md): what an attacker can and can't do, and the known limits.
- [CHANGELOG.md](CHANGELOG.md): security-relevant changes, release by release.
- [CONTRIBUTING.md](CONTRIBUTING.md): what we accept, and where fixes go.
- [badge.md](badge.md): a badge that shows the hourly check of the live site.

## Check the live site in one command

```sh
sh verify.sh
```

You need `curl`, `shasum` or `sha256sum`, and `ssh-keygen`. A Node version with no dependencies is `node verify.mjs`.

Success prints `OK n/n match <tag>`. Exit codes: 0 all files match, 1 a file differs or couldn't be fetched, 3 the signature isn't valid. Each release has a manifest of SHA-256 hashes and a signature on the GitHub release for its tag. The signer is `releases@boxed.one`, the namespace is `boxed-web-release`, and the key fingerprint is `SHA256:hd8jfDLXAojOVqNSH3heSSRbWarhiYRq1mWZ3CUNrmc`. From the first release, the manifest is also served at https://boxed.one/.well-known/boxed-manifest.txt and the current tag at https://boxed.one/version.json.

## What leaves the browser

- File contents: encrypted in 16 MB pieces with AES-256-GCM, each with its own random IV and its position bound in. Sent to the storage host.
- File and folder names: padded and sealed with AES-256-GCM under your name key.
- Keys: only in locked form. File keys are locked to public keys (RSA-OAEP, 4096 bit). Your private key is locked with a key made from your encryption password (Argon2id, 64 MB, 3 passes).
- Passwords: never. Only a sign-in secret made from your login password, and a signed one-time challenge.
- Sizes, times and the folder shape are readable by the server. See [THREAT_MODEL.md](THREAT_MODEL.md).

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
| Computer key package | In your browser, when you approve a computer | That computer's public key | `web/js/device-seal.js` |

## File-by-file map

All files in `web/js/` are served by boxed.one unmodified.

| File | What it does |
|---|---|
| `web/js/encryption.js` | Base64 and hex helpers, and the HMAC for file integrity |
| `web/js/chunked-crypto.js` | File encryption and decryption in 16 MB pieces |
| `web/js/keys.js` | Password stretching, the account key pair, locking and opening keys, file-key grants and their stamps |
| `web/js/link-keys.js` | Keys and secrets of download links and request links |
| `web/js/device-seal.js` | Sealing a key package to a computer that signs in with `boxed login` |
| `web/js/form-seal.js` | Sealing form answers and signatures for the form's owner |
| `web/js/inbox-link-secret.js` | The secret in an Inbox link's address, used to confirm where a file came from |
| `web/js/passkey-unlock.js` | Unlocking with a passkey's WebAuthn PRF secret |
| `web/js/passkeys.js` | Passkey sign-in and setup |
| `web/js/password-check.js` | Strength rules and the breached-password range check (first 5 characters of a SHA-1 hash only) |
| `web/js/names.js` | Name key, sealing and opening names, sealed activity entries |
| `web/js/shares.js` | Share keys, signed member lists, key letters, safety codes |
| `web/js/share-places.js` | Placing a share in one of your spaces |
| `web/js/grant-ack.js` | Confirming where files came from, before they open |
| `web/js/confirm-its-you.js` | Asking for a password before a sensitive action |
| `web/js/signed-out-cleanup.js` | Clearing keys and local records when you sign out |
| `web/js/inactivity-lock.js` | Auto-lock: clears keys from the page after a period away |
| `web/js/html-safe.js` | Making text safe to show in a page |
| `web/js/preview-sandbox.js` | Showing decrypted previews in a sandbox |
| `web/js/vendor/hash-wasm-argon2` | Argon2id as WebAssembly. Third party, MIT licence, with its own licence file |

Other folders:

| Path | What it is |
|---|---|
| `spec/make-vectors.mjs`, `spec/test-vectors.json` | Known-answer tests for every key, label and format. `node spec/make-vectors.mjs` rebuilds the answers |
| `test-vectors/` | Example encrypted folder package, for checking another implementation |
| `sdk/crypto.js` | A plain reference implementation of the same format |
| `verify.sh`, `verify.mjs`, `allowed_signers` | The live-site check and the public key it trusts |
| `.github/workflows/verify-live.yml` | The hourly public check |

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
