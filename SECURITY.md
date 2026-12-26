# Security policy

TracePcap hasn't had a thorough security review and isn't positioned as production-ready yet, so
expect vulnerabilities beyond the ones listed in its issues.

## Reporting a vulnerability

Open an issue with the
[**Security Report** template](https://github.com/NotYuSheng/TracePcap/issues/new?template=security.md).
For anything that isn't a security problem, use the
[Bug Report template](https://github.com/NotYuSheng/TracePcap/issues/new?template=bug.md).

Issues are public, so leave out real credentials, real people's traffic and details of anyone's
live deployment. If you'd rather report privately, use
[GitHub's private report form](https://github.com/NotYuSheng/TracePcap/security/advisories/new).

Test only on an instance you run yourself.

## What happens next

Reports are welcome and will be tracked, but fixes may stay in the backlog until there's demand or
support for production use. There is no guaranteed response time and no paid bounty. Reporters are
credited, unless they'd rather not be.

**Pull requests are welcome**, and are the quickest way to get something fixed. Branch from `dev` and
open the PR against `dev`; [CONTRIBUTING.md](CONTRIBUTING.md) explains how. Every
PR is reviewed closely, and some will be declined.

Fixes, when made, go into the latest code only; older releases don't get backports.

## What counts

Captures are untrusted input: they often hold hostile traffic. Anything in a capture that can run
code on the server, run script in the analyst's browser, or reach data it shouldn't is in scope,
and so is getting around login or roles when login is on.

These are known and documented, not vulnerabilities:

- **The base stack has no login.** Anyone who can reach it can use it, until you
  [turn on authentication](https://notyusheng.github.io/TracePcap/configuration/authentication.html).
- **Everyone who can sign in can see every capture.** Roles limit actions, not which captures
  a person sees.
- **Default credentials and published database and storage ports.** Change and close them as
  described in
  [Production hardening](https://notyusheng.github.io/TracePcap/operations/production-hardening.html).
