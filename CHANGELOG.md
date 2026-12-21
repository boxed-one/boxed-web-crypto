# Changelog

Security-relevant changes to the code in this repository, newest first. Each release has a tag like `web-YYYY.MM.DD` and a signed manifest on its GitHub release. Changes that don't touch security (layout, wording, colours) aren't listed. Dates are written YYYY-MM-DD. Each release links its signed manifest (`manifest.txt` and `manifest.txt.sig` on the GitHub release for its tag). The manifest covers every file, so `sh verify.sh` shows any change.

## web-2026.12.21.3 (2026-12-21)

- `web/js/shares.js`: sharing a folder that holds this account's own empty shares (left by opening the sharing dialog) stops those first and then shares the folder. The browser stops one only if it's one of its own plain shares with nobody in it, both by the server's counts and by the member list the owner signed, so a server can't use this to get a share with people stopped. Anything with people, a Team Folder or a computer inside still blocks the folder share.

## web-2026.12.21 (2026-12-21)

- `web/js/shares.js`, new `web/js/share-unshare.js`: **Stop sharing** removes a share entirely. The owner's browser re-locks every name the share's key locked (including items moved out of it) with the owner's own name key, then the share is deleted; a closed tab finishes on the next visit. A name that can't be opened becomes "Unnamed file" or "Unnamed folder".
- `web/js/shares.js`, `web/js/keys.js`: catch-up (and any run other than the owner's own first share of an item) never wraps a file key only the owner's key opens for a share unless the key carries the owner's stamp or a proof the browser checks (`grantConfirmed`). Others are listed as waiting for the owner to check them.
- `web/js/shares.js`: the owner's first share of an item wraps the files already in it only while the share's key is the one that browser just made (checked by its SHA-256), so a server can't pass off an existing share as new to get unchecked keys shared. Thumbnails are offered for a share only once their file is shared.
- Request links, Inbox Accept and Save to can put files into the owner's shared folders; such a file is hidden from members until the owner's browser has shared its key under the share key.
- `web/js/names.js`: a share-locked name that can't be opened shows as "A shared item".
- Not security-relevant, also in this release: Documents and My Files fixes (Show in My Files, Favorites, labels and markers). The manifest has new hashes for those files and the docs pages.

## web-2026.12.20.5 (2026-12-20)

- `web/js/passkeys.js`: a passkey sign-in now sends whether **Keep me signed in** is ticked (a yes/no). Nothing else changed in the passkey code; staying signed in never opens files, which still need the encryption password, PIN or Stay unlocked.
- No other changes to `web/js/`. Settings shows each browser once in Active Sessions, with "Kept signed in until" and the date for a kept browser. SECURITY.md and THREAT_MODEL.md mention Keep me signed in. The manifest has new hashes for Settings, the passkey file and the account docs page.

## web-2026.12.20.4 (2026-12-20)

- No changes to `web/js/`. The Documents editor shows pages as separate sheets with gaps, its Pages panel can add, go to and delete pages, and the formatting toolbar floats over the page. The bundled editor library now also exposes its decoration helpers (no new code from outside; same versions and licences). The manifest has new hashes for the Documents files.

## web-2026.12.20.3 (2026-12-20)

- No changes to `web/js/`. SECURITY.md and THREAT_MODEL.md now cover Documents: documents are encrypted Word files written, imported and exported in the browser, and the name on a comment or suggestion is a label, not proof of who wrote it. The homepage gains a Documents card.

## web-2026.12.20.2 (2026-12-20)

- No changes to `web/js/`. The Documents editor gains styles, paragraph spacing, smart quotes, code blocks, picture size, position and captions, table cell colours and borders, links to headings, a selection toolbar and focus mode. Pasted content now has its internal markers (heading anchors, suggestion and formatting-change marks) removed, and the only new kind of link allowed is one to a heading in the same document (`#h` plus 8 hex characters). A document saved by a newer version opens read-only until the page is reloaded. The manifest has new hashes for the Documents files.

## web-2026.12.19.7 (2026-12-20)

- `web/js/html-safe.js`: adds `bxMoveToSpace` to the list of click actions pages may run, so "Move to another space…" in the My Files menus opens its dialog (the click was blocked before). The list still only runs named functions; no other actions were added.
- No other changes to `web/js/`. The Documents editor has a new header, and the dashboard shows upload and download progress in the tab title (percentages only, never file names) from a new file, `/js/title-progress.js`. These aren't crypto code; like every file the site serves, they're covered by the signed manifest.

## web-2026.12.19.5 (2026-12-19)

- No changes to `web/js/`. The Documents page lists Markdown, text and web page files too and opens documents full screen, and the editor gains menus, a right-click menu, tooltips, fonts and sizes, line spacing, indents, page breaks and more. The manifest has new hashes for those files and a new one, `/js/documents/doc-ui.js`.

## web-2026.12.19.4 (2026-12-19)

- `web/js/keys.js`: new `documentMac`, an HMAC-SHA256 under the account's existing MAC key with its own label (`boxed-document-v1|`). The new Documents editor uses it to mark the `.docx` files the account wrote. A document whose mark is missing or doesn't match its Word parts opens read-only, so a file can't show one text in Boxed and another in Word. No new keys are made, and nothing new is sent to the server.
- The Documents editor itself isn't crypto code and isn't in `web/js/`. Like every file the site serves, it's covered by the signed manifest.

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
