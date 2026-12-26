# Security policy

## Reporting a vulnerability

Please report it privately, not in a public issue or pull request:
[**Report a vulnerability**](https://github.com/NotYuSheng/TracePcap/security/advisories/new)
(the repository's **Security** tab, then **Report a vulnerability**).

Helpful to include:

- the version or commit you looked at;
- what an attacker needs (network access, a crafted capture, a click by the analyst) and what
  they get;
- steps to reproduce, and whether you ran them or worked it out from the code;
- whether login was on or off.

Please don't attach captures holding real people's traffic or credentials; a small synthetic one
is best. Test only on an instance you run yourself.

One person maintains TracePcap, so there is no guaranteed response time and no paid bounty.
Reporters are credited in the published advisory or the fix, unless they'd rather not be.

## Supported versions

Fixes go into the latest code on `main`. Older releases don't get backports, so please update
to get a fix.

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
