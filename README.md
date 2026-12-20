# fidobroker

A narrow privileged FIDO broker. On Windows, raw FIDO HID access needs
elevation (Windows 10 1903 and later), and an application should not run
elevated just to sign in. `fidobrokerd` is the small elevated part: it owns the
authenticator, listens on an endpoint only one account can reach, and forwards
the few CTAP2 requests a **default-deny policy** allows. The application stays
unprivileged and talks to the broker through a client that is a
[go-authn/fido](https://github.com/go-authn/fido) `Transport`, so the same code
works against the broker or a local key.

```
 app (alice, unprivileged)                  fidobrokerd (elevated)
 fido.Open(client.Transport())  --frames->  ownerlisten (DACL / 0700, peer check)
                                            policy: CBOR decode, allow-list
                                            KeyBackend -> go-mswin/fido,
                                                          go-macos/fido,
                                                          go-gnulinux/fido
```

Status: v0.x, not yet released. Not reviewed by a third party.

## Policy

Specification: [FIDO CTAP 2.1 PS, errata 2022-06-21][ctap]. Everything not in
the table is refused (`NewPolicy` is default-deny, and a command it does not
name is refused whatever its parameters).

| Command (byte)                    | Spec    | Decision                                                                                                   |
|-----------------------------------|---------|------------------------------------------------------------------------------------------------------------|
| MakeCredential (0x01)             | 6.1     | allowed for an allow-listed `rp.id`, with a `pinUvAuthParam` (user verification); `up` may not be false; enterpriseAttestation (key 0x0A) refused |
| GetAssertion (0x02)               | 6.2     | same, for an allow-listed `rpId`                                                                           |
| GetNextAssertion (0x08)           | 6.3     | allowed only on a connection whose previous GetAssertion or GetNextAssertion succeeded                     |
| GetInfo (0x04)                    | 6.4     | allowed, no parameters                                                                                     |
| Selection (0x0B)                  | 6.9     | allowed, no parameters                                                                                     |
| ClientPIN (0x06) getKeyAgreement  | 6.5.5   | allowed (subCommand 0x02)                                                                                  |
| ClientPIN getPinUvAuthTokenUsingUvWithPermissions | 6.5.5, 6.5.5.7 | allowed (subCommand 0x06) only with permissions mc (0x01) and/or ga (0x02) and an allow-listed `rpId` |
| ClientPIN setPIN, changePIN, getPinToken, getPinUvAuthTokenUsingPinWithPermissions (0x03, 0x04, 0x05, 0x09), getPINRetries, getUVRetries | 6.5.5 | refused |
| Reset (0x07), BioEnrollment (0x09, prototype 0x40), CredentialManagement (0x0A, prototype 0x41), LargeBlobs (0x0C), Config (0x0D), any other byte | 6.6 to 6.13, 8.1 | refused |

Requests are limited to 7609 bytes (the CTAPHID maximum message, `fido.MaxMessage`), and
the CBOR is decoded by a strict canonical decoder (depth 8, 256 map pairs, 1024
array items, no indefinite lengths, no duplicate keys, map keys in CTAP2
canonical order (CTAP 2.1 section 8: lower major type first, then the shorter
encoding, then bytewise), no trailing bytes) before
the policy looks at it. The **original bytes** are forwarded, not a re-encoding.

A refusal is answered with the vendor status 0xF0 (CTAP 8.2 reserves 0xF0 to
0xFF for vendor use) and the connection stays usable; a broker fault (the key is
missing, the response is too large) is 0xF1. A client that does not know them
sees an unknown error and fails closed. The authenticator's own error statuses
pass through unchanged.

Refusals are logged, but a burst is bounded: a refusal is written once per
minute for each command (its specification name, or `unknown` for a byte the
policy does not name) and reason. A reason is the refusal's fixed message plus,
where that message prints a request value, a name from a fixed table: the
ClientPIN subcommand (its CTAP 2.1 name, or `other`), the decoder's error (one
of its fixed reasons), a parameter key below 0x10 and a permission mask below
0x40 (each, or `other`). Nothing a client sends makes a new kind, so the table
is bounded. Two refusals of different kinds each get their own line, even from
different connections.

What is shared: the same command, message and kind for **different relying
party ids** (so the second id is only counted, not named); every command byte
the policy does not name; every subcommand, parameter key or permission mask
that falls in `other`. It is an operational log, not an audit record of what
was refused.

Repeats inside the window are only counted. The count is written with the next
line of the same kind or at shutdown, so a burst that never recurs shows its
count late or never on a long-running service, and **a pending count is lost if
the process dies first**. The same applies to connections shed above
`MaxConns`.

What the broker cannot do: it never holds the PIN or the PIN/UV auth token, so
it **cannot verify the `pinUvAuthParam` HMAC**. "User verification required"
means a parameter of the right shape (16 to 32 bytes) is present; the
authenticator does the verification. The per-subCommand key sets for ClientPIN
and the 16 to 32 byte bound are this project's own narrowing of the request
and have **not been tested on hardware**.

## Wire format

Request and response frames: a 4-byte big-endian length (1 to 8192), then the
payload. A request payload is the CTAP command byte followed by the CBOR
parameters; a response payload is a status byte followed by the CBOR data.
One request is outstanding per connection. A byte arriving from the client
while a request runs cancels it and a closed connection cancels it too.

## Library

```go
// Server (the daemon does this).
ln, _ := ownerlisten.Listen(addr, ownerlisten.Options{})
srv := &fidobroker.Server{
    Policy:  must(fidobroker.NewPolicy("example.org")),
    Backend: &fidobroker.KeyBackend{Open: func(ctx context.Context) (*fido.Key, error) { return mswin.Open(ctx) }},
}
srv.Serve(ln)

// Client (the application).
cl, _ := fidobroker.Dial(ctx, addr)
key, _ := fido.Open(ctx, cl.Transport()) // a *fido.Key, as for a local device
out, err := key.CBOR(ctx, fido.CmdMakeCredential, params)
```

`Client.Do(ctx, cmd, params)` is the lower-level call. Errors are `*fidobroker.Error`
(`errors.Is(err, fidobroker.ErrPolicy)` for a refusal). `Client.Transport()`
is a virtual CTAPHID device: INIT, PING and WINK are answered locally, CBOR is
forwarded, U2F messages are refused.

## fidobrokerd

```
fidobrokerd --listen \\.\pipe\fidobroker --rp example.org [--rp login.example.org] [--allow S-1-5-21-...]
fidobrokerd --listen /run/user/1000/fidobroker/broker.sock --rp example.org
```

`--rp` is repeatable, exact match, at least one is required (with none the
broker could sign nothing). `--allow` names the one account that may connect
(default: the account running the daemon). Transports: go-mswin/fido v0.1.1,
go-macos/fido, go-gnulinux/fido; the first key found is used, one request at a
time.

### Windows service

On Windows `fidobrokerd` runs as a service through
[go-mswin/svc](https://github.com/go-mswin/svc) v0.2.0; started from a console it
runs in the foreground (Ctrl+C stops it). From an elevated prompt:

```
fidobrokerd install --listen \\.\pipe\fidobroker --allow S-1-5-21-1-2-3-1001 --rp example.org
fidobrokerd start
fidobrokerd stop
fidobrokerd uninstall
```

- **Rights on the service object: Administrators and SYSTEM only**
  (`D:P(A;;GA;;;BA)(A;;GA;;;SY)`, asserted by a test). Start, stop and
  configuration are not granted to any other account, the served user included:
  the service starts at boot.
- **Account.** The default is the virtual account `NT SERVICE\fidobroker`.
  **Two things are UNTESTED on real Windows: that the virtual account can be
  created and the service started under it, and that it passes the FIDO HID
  access check like LocalSystem.** The documented fallback is LocalSystem,
  chosen explicitly with `install --account localsystem`.
- `--allow` and at least one valid `--rp` are required at install (an empty
  `--allow` is refused: there is no default for the account that may connect).
- **Install path.** `install` registers the executable where it sits, so it
  refuses a binary (or a parent directory) that an account other than SYSTEM,
  Administrators and TrustedInstaller can write to, replace or re-permission.
  Move it under `C:\Program Files` first. **UNTESTED on a real Windows host**:
  the rule is unit-tested on synthetic ACLs, the ACL reader is only compiled.
- A requested stop reports exit code 0 to the Service Control Manager; an error
  at stop is logged, not reported. Recovery is set to `CrashOnly`: a process
  that dies is restarted after the recovery delay (5 s, then 30 s), but an
  error returned by the handler (pipe in use, bad flag, listener failure) is
  not retried, because it would come back identically and the "non-crash
  failures" flag only takes effect at the next system start. A panic in a
  request handler is not recovered: the process dies and is restarted, and
  **nothing writes the cause to the event log**, so a crash loop shows
  restarts without a reason.
- `stop` and `uninstall` wait 30 s; on a timeout they say the service was
  still running and, for `uninstall`, that it was **not** uninstalled.
- Run the daemon elevated when testing by hand; it warns when it is not.
- **Logging.** Under the Service Control Manager the lines go to the Application
  event log (source `fidobroker`); from a console they go to stderr (also when
  the event log cannot be opened, with a warning). A connection from another
  account is refused by ownerlisten (named-pipe DACL, then a client-SID check)
  and logged with a fixed text ("the peer is not the allowed account", "the peer
  could not be identified", "the peer was refused"): never a SID, user name,
  PIN, token or credential id. Every line has control characters replaced,
  SIDs redacted and is cut at 400 bytes. For a failure of the service only the
  first line of the error is logged, never a panic's stack (it names build paths
  and argument words).
- **Service account different from the allowed account.** The ownerlisten
  CI measured it on Windows: with the old pipe DACL the listener failed to keep
  accepting and the DACL test failed ([run](https://github.com/go-authn/ownerlisten/actions/runs/50538098776)); with the new
  DACL both pass ([run](https://github.com/go-authn/ownerlisten/actions/runs/50538101514)). That is all that was measured.

### Untested

Nothing below has run on a real Windows host with a real key:

- creating the virtual account `NT SERVICE\fidobroker` and starting the service
  under it;
- that account's access to the FIDO HID device;
- `svc` as a real Windows service (Service Control Manager, event log source,
  recovery actions, stop and uninstall timeouts);
- whether a virtual account can identify the client process of another user
  (the peer-SID check against a client of a different account);
- the install-path ACL check on real files.

## Risks and limits

- **Pipe-name squatting.** `Dial` does not check who serves a Windows pipe. An
  attacker who creates the pipe first receives the application's requests
  (which carry no secrets, but the results could be forged).
  Mitigation: start the service at boot; ownerlisten uses first-instance.
- **Parser differential.** The policy decodes the CBOR itself; the key decodes
  it again. The strict canonical decoder and the forwarding of the original
  bytes keep the two views the same, but a difference would be a bypass.
  The decoder is fuzzed (corpora in `testdata/fuzz`).
- **One key, shared.** Requests from all connections are serialised on a single
  key; an authorised client can occupy it (a request has a timeout, and waiting
  for the key honours it). Connections beyond `MaxConns` wait in a bounded queue
  and are shed when it is full; stopping the server does not wait for them. The
  GetNextAssertion series is tracked for the key, not per connection: another
  connection's use of the key ends it.
- **Extensions and resident keys are forwarded unexamined.** The policy checks
  the command, the RP ID and the options it names; it does not interpret
  `extensions` or `rk` in makeCredential and getAssertion. This is a stated
  policy limit, not a guarantee about what an extension or a resident
  credential does on the key.
- **ClientPIN narrowing** (above) is untested on hardware.
- The listener's guarantees are those of
  [ownerlisten](https://github.com/go-authn/ownerlisten), which is not tagged yet
  (this module uses a pseudo-version until it is).
- Whether `NT SERVICE\fidobroker` can be created, started and can open FIDO
  HID: **untested** (above); LocalSystem is the fallback.

## Development

`go test -race ./...` (Linux, macOS and Windows in CI), `go vet`, `gofmt`,
govulncheck, and a short fuzz run of each target. Licence: BSD-3-Clause.

[ctap]: https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html
