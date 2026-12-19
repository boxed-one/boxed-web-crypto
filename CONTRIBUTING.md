# Contributing

## What we welcome

- **Bug reports.** Open an issue. Say what you did, what you expected and what happened. Name the release tag (`sh verify.sh` prints it).
- **Questions and corrections to the docs.** If a doc doesn't match the code or the live site, open an issue.
- **Security reports.** Don't open a public issue. Follow [SECURITY.md](SECURITY.md).

## Code pull requests

We aren't accepting code pull requests yet. This repository mirrors what boxed.one serves, byte for byte. A change here that isn't in the live site would make the two differ, and that is exactly what `verify.sh` is meant to catch.

Where fixes go instead: report the problem as an issue or through the security contact. If it's a real problem, we fix it in our own source, publish a new signed release, and this repository is updated from it. Your report is credited in the [CHANGELOG](CHANGELOG.md) if you want it to be.

You're free to fork the code under the MIT licence. See [TRADEMARKS.md](TRADEMARKS.md) for the name.

## Why this might change

If we start taking code changes, we'll say so here, and say how they reach the live site.
