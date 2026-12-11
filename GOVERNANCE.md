# Governance

Startup-SBOM is a small project with one maintainer today. This document says how
decisions are made now and how that changes as more people join.

## Roles

**Contributors** are anyone who opens an issue, answers a question, reviews a pull request
or sends a change. No permission is needed; follow [CONTRIBUTING.md](CONTRIBUTING.md)
and the [Code of Conduct](CODE_OF_CONDUCT.md).

**Triagers** help keep the tracker healthy: they label and reproduce issues, ask for
missing details, close duplicates and point people to the right docs. They get the GitHub
*Triage* role, which cannot push code. A maintainer grants it to a contributor who has
been doing this work well for a while.

**Maintainers** are listed in [MAINTAINERS.md](MAINTAINERS.md). They review and merge pull
requests, decide on design questions, cut releases, handle security reports and own the
repository settings. Every maintainer must have two-factor authentication on GitHub (and
on PyPI, if they can publish).

## How decisions are made

* Day-to-day changes are decided in the pull request: a change is merged when a
  maintainer approves it and CI passes (the `ci-ok` check). Maintainers' own changes
  also go through pull requests.
* Larger changes (a new target scheme, package manager, init system or output format, a
  change to the security model in [SECURITY.md](SECURITY.md), anything that breaks the
  [public interface](Docs/support.md)) start as an issue or discussion, and the agreed
  design is recorded in `Docs/design/` before or with the code.
* With several maintainers, decisions aim for consensus. If there is none after a fair
  discussion, the maintainers vote and a simple majority decides. While there is one
  maintainer, that maintainer decides and explains why in the issue or pull request.
* Changes to the security model need the explicit approval of a maintainer, even when
  there is more than one reviewer.

## Becoming a maintainer

A contributor can become a maintainer after **sustained, reviewed contributions over at
least six months**: merged pull requests that show good judgement about the security
model, helpful reviews, or triage work. An existing maintainer nominates them in a
pull request that adds them to MAINTAINERS.md and CODEOWNERS; it is merged once every
existing maintainer has approved it (or, with one maintainer, once that maintainer
approves it). New maintainers start with review rights in their areas and get release
and admin rights once they have done a release together with an existing maintainer.

A maintainer can step down at any time by opening a pull request that moves them to an
"Emeritus" list in MAINTAINERS.md. A maintainer who has been inactive for twelve months
is asked whether they want to stay; if they do not answer within a month, they move to
Emeritus and their access is removed.

## Releases

Releases follow the [support and stability policy](Docs/support.md) and the steps in
[CONTRIBUTING.md, "Releasing"](CONTRIBUTING.md#releasing-maintainers). Any maintainer can
cut a release. Releases are cut only by pushing a `vX.Y.Z` tag; the release workflow
builds, signs, attests and publishes them, and PyPI publishing needs a maintainer's
approval on the `pypi` environment.

## If the maintainer is unavailable

* Security reports still go to the private channels in [SECURITY.md](SECURITY.md).
* Published releases stay available and verifiable: PyPI, GHCR and GitHub releases do not
  depend on anyone being online, and the provenance can be checked with
  `gh attestation verify`.
* The code is MIT licensed, so anyone can fork it and carry it on if the project stops.
* Once there are two maintainers, either one can act alone on urgent security fixes and
  releases when the other cannot be reached within the 48-hour acknowledgement window
  in SECURITY.md.

## Changing this document

Changes to this document go through a pull request and need the approval of every
maintainer.
