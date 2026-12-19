# Status badge

An hourly GitHub Action (`.github/workflows/verify-live.yml`) runs `sh verify.sh` against boxed.one and writes the result to `status.json` on the `status` branch. A shields.io endpoint badge can read that file and show whether the live site matched the last signed release.

## What status.json looks like

```json
{ "tag": "web-YYYY.MM.DD", "ok": true, "checked_at": "2026-12-19T08:17:04Z", "failed": [] }
```

If a file differs, `ok` is `false` and `failed` lists the paths. The run also fails, so GitHub shows a red mark and sends the usual notification.

## shields.io endpoint

shields.io's endpoint badge needs a JSON file in its own format. This repository keeps `status.json` in the Boxed format, so add a second file `badge.json` next to it if you want a coloured badge. For example, make it in the same workflow step:

```json
{ "schemaVersion": 1, "label": "live site", "message": "matches web-YYYY.MM.DD", "color": "brightgreen" }
```

On a mismatch use `"message": "differs"` and `"color": "red"`.

## Add the badge to a README

```markdown
![live site check](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fboxed-one%2Fboxed-web-crypto%2Fstatus%2Fbadge.json)
```


## Notes

- The workflow uses only the default `GITHUB_TOKEN` with `contents: write`. It has no other secrets.
- A GitHub schedule can start a few minutes late, and GitHub pauses scheduled runs on a repository that has had no activity for 60 days. Open the Actions tab and enable the workflow again if that happens. The `checked_at` time shows how fresh the result is.
- A green badge means the files matched at `checked_at`. It says nothing about a visit between two checks. See "What each check proves, and what it doesn't" in [VERIFY.md](VERIFY.md).
