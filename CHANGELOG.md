# Changelog

All notable changes are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/) (below v1, a breaking change bumps the
minor version).

## [Unreleased]

### Changed (review of PR 1)

- Server: a stop no longer blocks when `MaxConns` connections are open
  (waiting connections are queued and shed); waiting for the key honours the
  request context; the GetNextAssertion series is tracked per key.
- CBOR: map keys must be in CTAP2 canonical order (CTAP 2.1 section 8: lower
  major type first, then shorter encoding, then bytewise).
- Server: the GetNextAssertion series ends before the key is asked and is set
  again only by a successful assertion answer; the log of shed connections is
  held to one line per minute plus a count, and refusals to one line per minute
  for each command and reason (the refusal's constant format string plus, where
  it prints a request value, a name from a fixed table: the ClientPIN
  subcommand, the decoder's error, a small key or mask, one bucket for the
  rest; so the table is bounded), so refusals of different kinds do not hide
  one another. Refusals still share one window when they have the same command,
  message and kind, even for different relying party ids; when the command
  byte is not a named one (all unnamed bytes share one bucket); and when their
  value falls in an "other" bucket (a subcommand, key or mask outside the
  table). A count appears only at the next line of the same kind or at
  shutdown, and a pending count is lost on a crash: the log is not an audit
  record. A panic in a handler is not recovered: the process dies and the
  service manager restarts it (`CrashOnly`).
- Tests: every `refuseKind` call site of `policy.go` is checked to take its kind
  from a closed table and is driven with thousands of distinct values; a new
  site without coverage fails.
- Windows install: refuses an empty `--allow`, and an executable that a
  non-administrator can write to (untested on a real host); go-mswin/svc
  v0.2.0, recovery `CrashOnly`, stop/uninstall timeouts reported.
- Windows service logs go to the Application event log, with fixed refusal
  text, one line per failure, no SID and bounded length.
- Tests never open a real security key.
- README: untested list, policy limit on extensions and resident keys.
- Untested on a real host (see the README, section Untested): creating and
  starting the virtual account `NT SERVICE\fidobroker`; its access to the FIDO
  HID device; running as a real Windows service; whether a virtual account can
  identify the client process of another user; the install-path ACL check on
  real files.

### Added
- Default-deny CTAP2 policy: MakeCredential and GetAssertion for allow-listed
  relying party IDs with user verification, GetNextAssertion, GetInfo,
  Selection, and ClientPIN getKeyAgreement and
  getPinUvAuthTokenUsingUvWithPermissions (mc/ga only, allow-listed rpId).
- Strict canonical CBOR decoder with committed fuzz corpora.
- Bounded length-prefixed wire format, `Server` (on ownerlisten), `Client` and a
  go-authn/fido `Transport` (a virtual CTAPHID device).
- `KeyBackend` and the `fidobrokerd` command with an RP-ID allow-list.
- Windows service (go-mswin/svc v0.1.1): `install`, `uninstall`, `start`,
  `stop`; service object reachable by Administrators and SYSTEM only; virtual
  account by default, LocalSystem by `--account localsystem` (the virtual
  account is untested on real hardware).
