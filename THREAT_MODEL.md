# Threat model

This page says what someone who controls one piece of the system can and can't do. It is written to be checked against the code in this repository. For how to check it, read [VERIFY.md](VERIFY.md).

Boxed is end-to-end encrypted storage. Files and names are encrypted on your device with keys that Boxed doesn't have. Boxed stores ciphertext and locked keys.

## What is protected

- File contents, including old versions and the trash.
- File and folder names, with the file type sealed inside.
- Thumbnails, photo dates and places, comments, notes and activity entries.
- Documents, including their comments and suggestions. The editor, imports and exports run in the browser, and each document is stored as an encrypted Word file.
- Your private key. It is stored only in locked form.
- The keys of shares, links and computers you connect.

## What is not protected

Some information is needed to run the service. Boxed can see:

- Your email address.
- File sizes (exact), upload and change times, the folder structure, and how many items are in each folder.
- Your total storage use, and counts and times for share-link and Inbox activity.
- For sharing with other accounts: who shares with whom, each member's role, and when people joined, left or were removed.
- Whether an email address has a Boxed account, when someone looks it up to share with it.
- Which API token was used, and when.
- Support tickets.

The field-by-field list is in [SECURITY.md](SECURITY.md).

## What each party can and can't do

### Someone watching the network

Can see that you connect to boxed.one (through Cloudflare), to the storage host and to the breached-password service, and how much data moves. Can't read or change anything useful. Everything is HTTPS, and file contents are encrypted before they leave your device.

### The storage host

Holds the encrypted file pieces. Can see object sizes and when they're fetched. Can't read contents or names, and has no keys. It can lose or withhold data (see availability below).

### Cloudflare

Carries connections to boxed.one and protects the site from attacks. It handles the HTTPS connection, so it can see visitors' IP addresses, the pages they ask for, and what the browser and Boxed send each other: the metadata listed above, and files' names and keys in encrypted form. Can't read file contents or names, and never gets the part of a link after `#`. File pieces go straight to the storage host. Like Boxed, it is one of the parties that serve the website code, so "Whoever serves the website code" below applies to it too.

### The Boxed server and its database, and whoever has a copy of them

Can:

- See the metadata listed above.
- Refuse service, delay it, or delete data.
- Serve different code to the browser (see the next section).
- Hide items from a share member, or show items in a different folder of a share (see Known limits).
- Hold your private key in locked form, together with the server key that wraps it. As with any password-protected key, whoever runs the live service could try password guesses against it. Argon2id (64 MB, 3 passes) makes each guess slow and costly, but a weak encryption password is the thing that matters most here. Use a strong, unique one.

Can't:

- Read file contents, names, thumbnails, comments or notes. It has no file keys, name keys or private keys.
- Try passwords against your private key using a copy of the database alone. Locked keys are wrapped a second time with a server key that is kept outside the database. Without that key, a database copy has nothing to test guesses against.
- Add itself, or anyone, to a share. Member lists are signed by the owner and by Admins the owner named, and every member's browser checks the chain.
- Swap in a key of its own for your files. Your browser refuses a file key without a valid stamp made by your account, and a name key without a valid check.
- Slip one of your private files or folders into something you share and have your browser share it. Your browser and apps share by themselves only what carries a proof, made with your account's own secret, of its file key, name and folder, all the way up to the item you shared. Anything else waits until you've checked it by name.
- Make a valid proof for a file from a token, a computer or a request link. Those secrets are never held by Boxed in usable form.

### Whoever serves the website code

This is the web caveat. A browser loads the code each time you open the page, so whoever controls what boxed.one serves controls what runs. Code that runs on your page can, in principle, read what you type and what's on screen.

What limits this:

- The code is published here and served unmodified. `sh verify.sh` compares the live files with a signed list of hashes. See [VERIFY.md](VERIFY.md).
- From the first release, a signed release is published before the site changes, and an hourly check runs from outside Boxed.
- The Content Security Policy allows scripts only from boxed.one, and the browser sends data only to the hosts in the CSP.

What it doesn't do: it doesn't stop a change from being served between two checks to one person, and it can't tell you what a visitor was shown at one moment. The native apps give the strongest guarantee, because they are installed once and don't load their code from the website. They aren't released yet. Once released, we recommend them for your most sensitive files.

### Someone who learns your login password

Can sign in, but gets a locked session. Boxed sends no files, names or file keys. The browser does receive your private key, still locked by your encryption password, so what protects it from there is the strength of that password. Argon2id makes each guess slow. Use a strong, unique encryption password. The two passwords are separate and aren't derived from one another.

### Someone with your unlocked device

Can do what you can. Auto-lock and Lock now clear keys from the page. Downloaded files are decrypted and no longer protected by Boxed. If you ticked Keep me signed in, a closed browser opens Boxed signed in again for up to 30 days, but locked: your encryption password, PIN or Stay unlocked is still needed to open files.

### A browser extension with access to all sites

Can read what's on screen, including decrypted names and files. Use a clean browser profile for sensitive work.

### Someone you shared with

Has what you gave them. A removed member may have kept copies of files they opened, and the keys to them. See Known limits and the share notes below.

### Someone who has a share or download link

A link's key is in the part of the address after `#`, which browsers don't send to a server. Anyone with the full link can open the file. Set a password and an expiry for sensitive files.

### Your email account

A forgotten login password can be reset by email. That signs out every device and doesn't change your encryption password or your files. It doesn't open your keys.

## Known limits

These are the limits of sharing with accounts, as listed on https://boxed.one/security-overview.php.

- **Removed members:** see "Removing someone" below. Contents aren't re-encrypted when someone is removed.
- **A removed Admin and a compromised server:** together they could show someone an old history of member lists from before the Admin was removed. Browsers that have already seen the owner's newer list refuse it, so the risk is mainly to people invited through that false history. When the owner next uses Boxed, their browser signs the current list again.
- **What's listed in a share:** the server decides which items appear in a shared folder and where. It can't read them, but it could hide items from members or show them in a different folder of the share. Names inside a share aren't tied to their item, so within one share it could swap two names.
- **Leaving and declining aren't signed.** A server could pretend someone left or declined, which only takes their access away; it could do that anyway.
- **An Uploader's signature covers the file and its key, not its name.**
- **Catch-up from SDK and command line versions before 1.13.0** doesn't check your stamp on each file key before sharing it with a folder. Use 1.13.0 or newer for `boxed catch-up`, `boxed sync` and `boxed mcp`.
- **Files sent to a shared folder** through a request link, Accept or Save to reach the people in it only after your browser has checked them. A file it can't check waits until you open it yourself and confirm it.
- **Folder download links:** anyone who opened one keeps the keys of what was in it then. Revoking the link, or changing a file afterwards, stops new downloads but doesn't take back what they already have. The server knows which of your files and folders are in a link (not their names), and could hide an item from a visitor; it can't make a visitor's browser open a different file, name or folder layout than the one you added.
- **Shares moved to a space update from your default space.** After a share's key changes, the space shows "Needs your default space" until you open your default space once.

### Removing someone

Removing someone cuts off their access on the server at once. The share then gets a new key, wrapped only for the people still in the share, and every file key and name is re-locked under it. File contents aren't re-encrypted.

Stopping a share cuts off everyone's access at once, revokes the computers and API tokens limited to it and turns off its invite links. The owner's browser then re-locks every name that was locked with the share's key under the owner's own name key, and the share and all its keys are deleted.

A file a request link, Inbox Accept or Save to puts into one of the owner's shared folders is hidden from the people in it until the owner's browser has checked its key (the link's proof, or the owner's own stamp) and shared it. The owner's browser, and SDK and command line 1.13.0 or newer, never share a file key that only the owner's key opens unless it carries such a check. The website, the apps, SDK and command line 1.15.0 and Python SDK 1.13.0 or newer also check that the file, its name and its folder belong together. What can't be proven waits until the owner has checked it by name.

A removed member may have kept copies of files they opened, and the keys to them. If they later also got hold of the encrypted files, for example from the storage host, they could open files that existed while they were a member. Files added after they're removed are protected by the new key.

## Out of scope

These aren't things the encryption can defend against:

- **A compromised device or browser extension.** Malware, or an extension with access to all sites, sees what you see, including decrypted names and files.
- **Someone watching your screen** or looking over your shoulder.
- **Denial of service.** Anyone able to take the service offline, or to delete data it holds, can stop you reaching your files. Keep your own backup.
- **Social engineering.** Someone who tricks you into sharing a link, entering a password on a copy of the site, or approving a computer you don't recognise.
- **Future quantum attacks on today's public-key parts.** The account and share keys use RSA-4096 (RSA-OAEP) and Ed25519 signatures. A large quantum computer could break these. File contents, names and the password-based locks use AES-256-GCM, HKDF-SHA256 and Argon2id, which are not affected in the same way. Nothing here is post-quantum yet.

## Plain statements

- **Subresource Integrity isn't used.** The Content Security Policy allows scripts only from boxed.one (plus a per-request nonce), and the signed manifest lets anyone compare every served file with the release. Those two cover script integrity here. The policy is sent with every page and is shown by the `curl -sI` commands in [VERIFY.md](VERIFY.md).
- **Web builds aren't "built".** The files in `web/js/` are served as written, with no bundler or compiler step, so there is nothing to reproduce. `verify.sh` compares the served bytes directly with the signed hashes.
- **No independent audit yet.** None has been published. We're actively reaching out to independent security firms, such as Cure53, for a third-party audit. We'll name the firm and publish its findings.

## Other limits

- **Metadata** is readable, as listed above. Sizes, times, folder shape and who shares with whom aren't hidden.
- **Availability.** Encryption protects what Boxed can read, not whether Boxed is there. Whoever controls the server can delete data or refuse to serve it. Keep your own backup.
- **The website** loads its code every visit. See above. The native apps give the strongest guarantee, once released.
- **No independent audit has been published yet.** We're actively reaching out to independent security firms, such as Cure53, for a third-party audit. We'll name the firm and publish its findings.
- **A request link's proof** shows that a file came through someone holding the link's full address, not who sent it. Give a link a new address if it has spread further than you meant.
- **A passkey that syncs** (iCloud Keychain, Google Password Manager, a password manager) is as safe as that account. A security key or a passkey kept on one device is safest.
- **A token or computer for All spaces** holds the keys of every space it was given, so it opens them without their encryption passwords. Prefer a token for one space.
- **Whoever runs the service** holds your locked private key, so they could try password guesses against it. This is the general property of any password-protected key. It is why a strong, unique encryption password matters.
- **Names on document comments and suggestions** are saved as text inside the document, so they're labels, not proof of who wrote them.
- **Strong encryption passwords matter.** Boxed can't reset a forgotten encryption password. The recovery key is the only way back in. Guessing is slow and expensive, but a weak password is still a weak password. The browser refuses short, common and patterned ones.
