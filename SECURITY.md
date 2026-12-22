# Security Policy

## Supported versions

Only the latest release on PyPI receives security fixes.

## Reporting a vulnerability

Please do not open a public issue. Email **security@lauren-py.dev**, the security contact of
the Lauren framework, with "lauren-guards" in the subject and:

- the affected version and configuration,
- what an attacker gains,
- steps or a small program that reproduces it.

## Scope

In scope: authentication or authorization bypass, forged or replayed credentials, spoofed
client addresses, information disclosure in responses or logs, and denial of service that an
unauthenticated client can cause through a guard.

Out of scope: the logic inside your own `verify` callables, session stores you implement, and
vulnerabilities in the framework itself (report those to
[lauren-framework](https://github.com/lauren-framework/lauren-framework/blob/main/SECURITY.md)).
