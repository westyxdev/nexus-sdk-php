# Nexus PHP SDK

This is one of the Westyx Nexus SDKs - eight backend SDKs (Go, .NET, Node.js, Python, Spring Boot, Kotlin, PHP, Rust) and three browser SDKs (Angular, React, Vue) sharing one wire contract against the Nexus API. Two invariants apply everywhere: `is_public` was removed from the sync contract (2026-05-25) - a public (`wxp_`) key receives all configs and flags with no per-item visibility filter, and a secret operation is refused by key type/service kind instead; and every release is **tag-driven** - a pushed `vX.Y.Z` git tag on a commit reachable from `origin/main` triggers the publish pipeline, a `main` commit alone releases nothing. This file covers only this repository's own identity, build, test and release commands.

## Identity
- Package: `westyx/nexus` (Packagist and the GitLab Composer registry)
- Minimum: PHP `>=8.3` (`composer.json` `require.php`); PHPUnit `^12`

## Build / test
- Install deps: `composer install`
- Test: `vendor/bin/phpunit`
- If PHP/Composer are not installed, run them in the CI image with podman (`php:8.3.36-cli`) - never skip tests.

## Release
Tag-driven. Push a semver tag `vX.Y.Z` on a commit reachable from `origin/main`; CI publishes the package to the GitLab Composer registry with the version from the tag. Committing to `main` does not release. No tag = no release.

## Docs to update on release
- The public docs (`public-documentation` repository, `sdks/php`) are the single source: the release's entry at the top of `version-history.mdx`, the latest release on `index.mdx`, the pinned version in `installation.mdx`, and every page whose behaviour changed
- The wiki (`php.wiki`) is generated from them with that repository's `scripts/wiki_from_docs.py php`; never edit a generated page by hand
- This repo's README "Latest release" line and `CHANGELOG.md`
