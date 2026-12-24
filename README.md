<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/amethystora-wordmark-dark.png">
    <img alt="Amethystora" src=".github/assets/amethystora-wordmark-light.png" width="360">
  </picture>
</p>

<h3 align="center">Apps: the apps and services of Amethystora, in Rust</h3>

<p align="center">
  <a href="https://github.com/Arsslensoft/Amethystora-Apps/actions/workflows/checks.yml"><img alt="Checks" src="https://github.com/Arsslensoft/Amethystora-Apps/actions/workflows/checks.yml/badge.svg?event=merge_group"></a>
  <a href="https://github.com/Arsslensoft/Amethystora-Apps/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/Arsslensoft/Amethystora-Apps/actions/workflows/codeql.yml/badge.svg?branch=main"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/Arsslensoft/Amethystora-Apps"><img alt="OpenSSF Scorecard" src="https://api.scorecard.dev/projects/github.com/Arsslensoft/Amethystora-Apps/badge"></a>
  <br>
  <a href="LICENSE"><img alt="Licence: Apache-2.0" src="https://img.shields.io/badge/licence-Apache--2.0-blue"></a>
  <a href="cosign.pub"><img alt="Signed with cosign" src="https://img.shields.io/badge/layers-signed%20with%20cosign-6f42c1"></a>
  <a href="CONTRIBUTING.md#signing-off-dco"><img alt="DCO: signed off" src="https://img.shields.io/badge/DCO-signed--off-3fb950"></a>
  <a href="https://www.conventionalcommits.org/en/v1.0.0/"><img alt="Conventional Commits" src="https://img.shields.io/badge/Conventional%20Commits-1.0.0-fe5196?logo=conventionalcommits&logoColor=white"></a>
  <a href="https://docs.renovatebot.com"><img alt="Renovate" src="https://img.shields.io/badge/renovate-enabled-1a1f6c?logo=renovatebot&logoColor=white"></a>
</p>

# Amethystora Apps

The apps and services of [Amethystora](https://github.com/Arsslensoft/Amethystora), one Cargo workspace in Rust. They are built,
tested, signed and published from here as one layer, and Amethystora pins it by digest instead of compiling it again for
every commit.

> [!NOTE]
> The move out of the Amethystora repository is under way. Until it is done, Amethystora still builds these itself.

## Signatures

What is published from here is signed with this repository's own [cosign](https://docs.sigstore.dev) key, whose public
half is [`cosign.pub`](cosign.pub). It is not the key Amethystora's images are signed with.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report a vulnerability privately, as [SECURITY.md](SECURITY.md) says.

## Licence

[Apache-2.0](LICENSE), with the credits in [NOTICE](NOTICE).
