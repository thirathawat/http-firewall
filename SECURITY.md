# Security policy

## Supported versions

Security fixes apply to the latest version only.

## Report a vulnerability

Don't open a public issue for a security vulnerability. Instead,
[report it privately on GitHub][report]. In the report, include the following
information:

*   The version that you use.
*   The steps to reproduce the problem.
*   What an attacker can do.

The following are vulnerabilities:

*   A part of a request reaches the application without the checks that the
    [README](README.md) describes.
*   A client borrows an exception for a path, or gets around the restriction of an endpoint,
    in a way that the README doesn't describe.
*   The log contains a query, a header field, or a body.
*   A client stops the firewall, or makes it use much more memory or processor time than
    [Limitations](README.md#limitations) describes.

A new way to write an attack that the built-in rules don't find isn't a vulnerability of
the firewall. To suggest a rule for it, open an issue.

[report]: https://github.com/thirathawat/http-firewall/security/advisories/new
