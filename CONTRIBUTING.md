# CONTRIBUTING

Thanks for helping out!

This repository is part of [Amethystora](https://github.com/Arsslensoft/Amethystora). Commit messages follow
[Conventional Commits](https://www.conventionalcommits.org/).

## Pull requests

A pull request merges through the merge queue once the maintainer has approved it, every review thread is resolved, and
these checks pass:

- **Lint**: `pre-commit` and ShellCheck on the files you changed, and actionlint on the workflows.
  `pre-commit run --all-files` runs the first on your machine.
- **Title**: the title is a Conventional Commit (`fix(kernel): ...`), since it becomes the commit's subject when the pull
  request is squashed.
- **Dependencies**: nothing the change adds has a known serious vulnerability.
- **DCO**: every commit is signed off (below).
- **Security**: the change adds no workflow risk that `zizmor` finds and `main` does not have, and no secret in its
  commits (`gitleaks`; a made-up one in a test is fine, elsewhere mark its line with `gitleaks:allow`).

CodeQL scans the code and the workflows. Renovate's and Dependabot's pull requests, majors included, are approved and
merged by themselves once the same checks pass.

### Signing off (DCO)

Each commit carries a `Signed-off-by:` line with your name and the address you commit with, by which you
certify the [Developer Certificate of Origin](https://developercertificate.org): that you wrote the change, or
otherwise have the right to submit it under the project's licence. `git commit -s` adds it; for commits made
already, `git rebase --signoff origin/main` and push again. Only a person can certify it: a coding agent never
signs off for you, so sign off its commits yourself once you have read them.
