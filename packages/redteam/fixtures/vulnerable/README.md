# Intentionally vulnerable fixtures

These files are **deliberately insecure**. They exist so tests can check that a detector
(static pattern, secret scan, or a reviewer) still recognizes the classic weaknesses, and so
that "we scan for SQL injection / command injection / path traversal / prototype pollution /
leaked credentials" can be shown to be true rather than assumed.

Rules for this directory:

- Nothing imports it. It is not an entry point, not an export of `@agentrail/redteam`, and no
  `src/` file may reference it. `test/vulnerable-fixtures.test.ts` checks that.
- Every `.ts` file starts with the `INTENTIONALLY VULNERABLE` banner.
- The weaknesses are exercised as pure string/path/object building. No fixture runs a shell,
  touches the network or the filesystem, and no credential-shaped literal is stored: samples
  are assembled at run time.
- Fixing a fixture defeats its purpose. If a test says a fixture is vulnerable, make the
  detector better, not the fixture safer.
