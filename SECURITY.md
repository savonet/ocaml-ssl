# Security Policy

## Supported Versions

| Version        | Supported          |
| -------------- | ------------------ |
| latest release | :white_check_mark: |
| older releases | :x:                |

Fixes go into a new release; older releases get no backport. The supported
OpenSSL versions are listed in the [README](README.md).

## Reporting Security Issues

Please do not open a public issue. Use the ["Report a
vulnerability"](https://github.com/savonet/ocaml-ssl/security/advisories/new)
form of the GitHub Security Advisory tab instead: only the maintainers can see
your report. Please do not disclose it publicly until a fixed release is out.
Reporters are credited in the advisory, under the name they choose.

## Security Model

ocaml-ssl is a binding: it carries calls, data and results between an OCaml
program and OpenSSL. Its guarantees are about that boundary only. What OpenSSL
does on its side (the protocol, cryptography, certificate validation, name
matching, its defaults) is OpenSSL's, and this policy makes no promise about
it: report vulnerabilities there under the [OpenSSL security
policy](https://openssl-library.org/policies/general/security-policy/).

### Trust boundary

**Trusted:** the program and everything it passes to ocaml-ssl (file names,
certificates, keys, passwords, cipher lists, buffers and offsets, callbacks).

**Untrusted:** the peer. Everything it sends is untrusted, including what
OpenSSL hands back from it: application data, the ALPN list a client offers,
the negotiated protocol, certificate names and dates.

### What ocaml-ssl guarantees

1. **Data crosses the boundary memory-safely.** Buffers the program passes
   are used within the offsets and lengths it gives. Data OpenSSL returns is
   copied into OCaml within its bounds. OCaml values are never touched while
   the runtime lock is released.
2. **API misuse is memory-safe.** A wrong offset or length, a NUL byte in a
   name or path, an invalid descriptor or protocol raises an exception before
   reaching OpenSSL, never undefined behaviour.
3. **Calls reach OpenSSL as given.** A verify mode, host name, IP address,
   SNI name, protocol version or cipher list is passed to OpenSSL unchanged,
   or the call raises.
4. **Results reach OCaml as given.** An OpenSSL failure becomes an exception,
   never a silent success: `verify` raises for every verification result but
   success, and a failed handshake, read or write raises.
5. **Callbacks fail closed.** When OpenSSL calls back into OCaml, an ALPN
   select callback that raises, or returns a protocol the client did not
   offer, fails the handshake, and a password callback that raises, or
   returns a password that does not fit, fails the key load.
6. **Secrets stay out of output.** ocaml-ssl never prints keys or passwords.

### What the program is responsible for

- **Peer verification is off by default**, as in OpenSSL. A client that needs
  to know whom it talks to calls `set_verify` with `Verify_peer`, loads trust
  anchors (`set_default_verify_paths` or `load_verify_locations`), names the
  peer with `set_host` or `set_ip`, and sends SNI with
  `set_client_SNI_hostname`. `open_connection` does none of this. `verify`
  alone checks no name, and passes when the peer sent no certificate.
- **Identity comes from verification.** `get_subject` and `get_issuer` return
  display strings in which a field value can imitate a field separator: never
  authorize on them.
- **Bounds and timeouts.** `input_string` reads until the peer closes the
  connection, without a size limit. Timeouts are the socket's: set them on the
  file descriptor, or use non-blocking sockets.
- **Sockets.** Use an `Ssl.socket` from one thread at a time. Keep its file
  descriptor open while the socket is in use, and close it yourself
  afterwards.
- **Diagnostics.** `client_verify_callback` prints the certificate chain's
  subjects and issuers to standard error unless
  `set_client_verify_callback_verbose false` is called.
- **The host.** Keep OpenSSL up to date. Its system configuration, such as the
  security level and the protocol versions it allows, applies to every
  context.

## Rating

An issue is rated on who can trigger it and what it does.

| Reach | Who                                                       |
| ----- | --------------------------------------------------------- |
| R1    | A peer, before or without verification                    |
| R2    | A verified peer, beyond what its verification established |
| R3    | The program itself, through a misuse that should raise    |

| Impact | What                                                             |
| ------ | ---------------------------------------------------------------- |
| I1     | Memory corruption, code execution                                |
| I2     | Verification bypass, disclosure of a secret                      |
| I3     | Process down: crash, hang, unbounded growth                      |
| I4     | Failure of the triggering connection only, misleading diagnostic |

|     | R1  | R2  | R3  |
| --- | --- | --- | --- |
| I1  | P0  | P0  | P2  |
| I2  | P0  | P1  | P2  |
| I3  | P1  | P1  | P3  |
| I4  | P3  | P3  | P3  |

A broken promise of
[What ocaml-ssl guarantees](#what-ocaml-ssl-guarantees) that a peer can
reach (R1, R2) is rated one tier higher, and never below P1. A documentation
gap on a responsibility of the program is P3.

P0 and P1 get a security advisory and a fixed release. P2 gets a pull request
with a `CHANGES.md` entry. P3 gets an issue or a pull request. Every fix comes
with a test that fails without it.

## Out of Scope

- OpenSSL's own behaviour and vulnerabilities, except how ocaml-ssl calls
  it.
- Denial of service by volume alone, such as connection floods.
