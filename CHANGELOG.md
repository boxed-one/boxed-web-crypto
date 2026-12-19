# Changelog

Security-relevant changes to the code in this repository, newest first. Each release has a tag like `web-YYYY.MM.DD` and a signed manifest on its GitHub release. Changes that don't touch security (layout, wording, colours) aren't listed. Dates are written YYYY-MM-DD. Each release links its signed manifest (`manifest.txt` and `manifest.txt.sig` on the GitHub release for its tag). The manifest covers every file, so `sh verify.sh` shows any change.

## web-2026.12.19.3 (2026-12-19)

- No changes to `web/js/`. New About page and updated wording about security reviews and the planned independent audit, so the manifest has new hashes for those pages.

## web-2026.12.19.2 (2026-12-19)

- `verify.sh` follows the redirect GitHub uses for release downloads, for the manifest and its signature only. Both are checked against the release key, so where they come from doesn't matter. Site files are still fetched without following redirects.
- No changes to `web/js/`. The site's pages now link to this repository, so the manifest has new hashes for those pages.

## web-2026.12.19 (2026-12-19), first release

First public release of the browser crypto code (`web/js/`, 19 files, plus the Argon2id WebAssembly build in `web/js/vendor/`).

What it includes:

- Key derivation: Argon2id (64 MB, 3 passes) and HKDF-SHA256, with a separate login secret so the encryption password never leaves the device.
- File encryption: AES-256-GCM in 16 MB pieces, a fresh random IV per piece, and each piece's position, the piece count and the file size bound in as additional data.
- Names: padded to fixed lengths and sealed with AES-256-GCM.
- Keys: RSA-OAEP 4096-bit grants for file keys, with a stamp from the account that the browser checks before it opens a key.
- Sharing: signed member lists (Ed25519), signed key letters and safety codes. The browser refuses an older list than the newest one it has seen.
- Links: download-link keys and request-link secrets kept after `#`, which browsers don't send to a server.
- Known-answer test vectors (`spec/`), a reference implementation (`sdk/crypto.js`), and the check `verify.sh` / `verify.mjs`.
- A signed manifest of every file the site serves, and an hourly public check on GitHub.

Known limits are listed in [THREAT_MODEL.md](THREAT_MODEL.md).
