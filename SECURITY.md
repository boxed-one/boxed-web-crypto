# Security

This page lists what Boxed's server stores, field by field, and how to report a problem. For what an attacker can and can't do, read [THREAT_MODEL.md](THREAT_MODEL.md). For how to check the code yourself, read [VERIFY.md](VERIFY.md).

## What the server stores

| Item | Stored as | Readable by Boxed? |
|---|---|---|
| File contents and old versions | AES-256-GCM ciphertext in 16 MB pieces, on the storage host | No |
| File and folder names | Sealed with your name key, padded to fixed lengths. The file type is sealed inside | No |
| Thumbnails, photo dates and places | Sealed with a key derived from your name key | No |
| Comments, notes, activity entries | Sealed | No |
| Documents (text, comments, suggestions) | Ordinary encrypted `.docx` files, written, imported and exported in the browser. The document list is one encrypted file with no titles or text | No |
| Your public key | As is | Yes. It is public |
| Your private key | Locked with a key made from your encryption password (Argon2id, 64 MB, 3 passes), then wrapped again with a server key kept outside the database | No. It has neither your password nor the file keys |
| A second copy of your private key | Locked with your recovery key. Another copy for each passkey you allow to unlock | No |
| File keys ("grants") | Each one locked to a public key, with a stamp that your account made it | No |
| Name key | Sealed to your public key, with a check made by your account | No |
| Share keys | Locked to each member's public key, in key letters signed by whoever made them | No |
| Member lists of shares | Signed by the owner (and by Admins the owner named) | Yes, as lists. It can't change them without the signatures failing |
| Download link keys | Never sent. They are in the part of the address after `#` | No. Boxed stores the file key sealed with the link key |
| Folder download links | Each folder and file in the link sealed with the link key (its name, its folder, and which stored file it is), each file key sealed with it too, and the owner's copy of the link key sealed with the name key | No. Boxed sees how many items a link has and which of your files and folders they are |
| Your login | A hash of your sign-in secret, wrapped with a server key. Never your password | No |
| Passwords, PINs and link passwords | Hashes, wrapped with a server key | No |
| Share and Inbox link tokens | A hash | Looked up by hash |
| Email address | As is | Yes |
| Name, phone number, profile picture | Sealed with a server key, because Boxed uses them in emails and on Inbox pages | Yes, by the server |
| Sign-in IP addresses and browsers, device names | The server sees them when a request arrives, then stores them sealed to your account's public key. Only your unlocked browser opens the stored copy. How long each is kept is in the Privacy Policy | Seen when the request arrives; not readable once stored |
| API token activity (what, from where) | The server sees it when a request arrives, then stores it sealed to your account. How long it's kept is in the Privacy Policy | Seen when the request arrives; not readable once stored |
| File sizes | Readable. Exact | Yes |
| Upload and change times | Readable | Yes |
| Folder structure | Readable: how many items, and what's inside what | Yes |
| Who shares with whom, roles, invite and removal times | Readable | Yes |
| Which API token was used, and when | Readable | Yes |
| Whether an email has an account (when someone looks it up) | Answered, unless you turned lookups off | Yes |
| Support tickets | As written | Yes |

If someone obtained a copy of Boxed's database, share and Inbox links, session ids, Keep me signed in tokens and every password, PIN and sign-in hash are stored as hashes or wrapped with the server key. IP addresses, browsers and device names are stored sealed to each account. Locked private keys need both the server key and your encryption password. What's left readable is mainly email addresses, sizes, times and folder structure.

The [Privacy Policy](https://boxed.one/privacy.php) lists everything, with how long each item is kept.

## What is in this repository

The browser code that makes keys, encrypts and decrypts, and checks proofs (`web/js/`), the third-party Argon2id WebAssembly build it uses (`web/js/vendor/hash-wasm-argon2`), test vectors (`spec/`, `test-vectors/`) and a reference implementation (`sdk/crypto.js`). The server code isn't published.

## How this repository is produced

It is a filtered export from a private repository. It is built from an allowlist with a secret scan, and each release is one squashed commit. The `web/js/` files are byte-identical to what boxed.one serves. See [README.md](README.md).

## Report a problem

Found something? We want the report.

- Use the contact form at https://boxed.one/contact.php?topic=security (choose "Security report").
- Or email security@boxed.one. Email isn't end-to-end encrypted, so the form is more private.
- Or read https://boxed.one/.well-known/security.txt for the current contact details.
- Tell us how to reproduce it. A short set of steps is enough.

If you can, tell us which release tag you tested (the tag that `sh verify.sh` prints) and whether it affects the website, the apps or the command line.

### What to expect

- **Response time (an aim, not a promise):** we aim to acknowledge a report within 3 business days.
- **Supported:** the current live release. The tag is in `version.json` and printed by `sh verify.sh`.

### Reports written with AI help

AI tools are fine to use. Please include a working proof: steps we can run, or a short script, and what you saw. Don't send unverified scanner output or a list of things a tool flagged. A report we can't reproduce takes longer.

### Good-faith research

We won't take legal action against research done in good faith that:

- only uses your own accounts, or ones you have permission to test;
- doesn't access, change or delete other people's data;
- doesn't degrade the service;
- gives us reasonable time to fix the issue before it's made public.

Don't send us real files or other people's data. Please don't test with denial-of-service traffic.

### What's in scope

- A way to read file contents, names or keys that Boxed shouldn't have.
- A way to make the browser accept a key, a member list or a file that it should refuse.
- A mismatch between what the repository says and what boxed.one serves.
- A mistake in the documentation that would mislead someone checking the code.

Weaknesses in the metadata that the threat model already lists aren't new findings. If you think a listed limit is worse than we say, tell us.

## Signed releases

Release manifests are signed with the key `releases@boxed.one` (namespace `boxed-web-release`), fingerprint `SHA256:hd8jfDLXAojOVqNSH3heSSRbWarhiYRq1mWZ3CUNrmc`. See [VERIFY.md](VERIFY.md).
