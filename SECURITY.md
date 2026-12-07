# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `rweb`, please report it privately by emailing the
maintainer at `lexlapax@gmail.com` rather than opening a public GitHub issue.

Please include:
- The version (`rweb --version`) and platform (Linux, macOS, or Windows).
- Steps to reproduce or a minimal proof of concept.
- Your assessment of the impact.

You can expect an acknowledgment within 7 days. Once a fix is ready, we will coordinate disclosure
and credit you in the release notes if you wish.

## Supported Versions

Only the latest minor release line (`0.6.x`) receives security fixes.

## Scope and Threat Model

`rweb` bridges an authenticated web browser to a local Rex server with the full privileges of the
local user running Rex. Its security boundaries are:

- **Transport & access control:** listens only on a private `0600` unix socket (Linux/macOS) or
  exclusively bound loopback TCP (`127.0.0.1` and `[::1]`), never on a network interface.
- **Authentication:** requires either Tailscale Serve identity headers (`Tailscale-User-Login`,
  with `X-Forwarded-For` own-address/loopback/link-local rejection, `Host`/`X-Forwarded-Host`
  allowlisting, Funnel refusal, and a backend secret on loopback TCP) or a high-entropy token with
  path-scoped `HttpOnly; SameSite=Strict` cookies (plus `; Secure` when configured behind HTTPS)
  and separate rate limits for direct and cookie attempts.
- **Browser boundary:** strict Content-Security-Policy (`default-src 'none'`), `Origin` matching on
  scheme, host, and port for WebSockets and `PUT` uploads, control/BiDi sanitization on pasted text,
  and explicit confirmation before opening terminal OSC 8 links or multiline unbracketed pastes.
- **Local filesystem & OS checks:** verifies ownership, permissions, ACLs, mount trust (local
  non-OverlayFS filesystems on Linux, local fixed ACL-capable NTFS volumes on Windows), and refuses
  symlinks/reparse points and reserved device names for secrets, sockets, uploads, and `tailscale`.
- **Single-user caveats:** `rweb tailscale` on macOS/Windows (backend secret in Serve target) and
  `rweb ssh` on Windows (loopback TCP port) are intended for single-user machines only; on shared
  Linux hosts, use unix sockets (`rweb tailscale` or `rweb ssh`).

## Release Verification

Release `SHA256SUMS` files from `0.3.0` onward are signed with OpenSSH (`ssh-keygen -Y sign`,
namespace `file`) using a key the owner approves per signature. The pinned `rweb-release` public key
is in [`tools/release-signers`](tools/release-signers):

```
rweb-release namespaces="file" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB0wc9eAtN/xCGWv2pru3OpgCrJd6mUNNxhHU7ht0RdW
```

Verify a release download (Linux / macOS — save the line above as `rweb-release-signers`, or pass
`tools/release-signers` from a checkout):

```sh
ssh-keygen -Y verify -f rweb-release-signers -I rweb-release -n file -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing   # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
```

On Windows (PowerShell):

```powershell
Get-Content -Raw SHA256SUMS | ssh-keygen -Y verify -f rweb-release-signers -I rweb-release -n file -s SHA256SUMS.sig
(Get-FileHash -Algorithm SHA256 rweb-<version>-windows-x86_64.zip).Hash.ToLower()
Select-String windows-x86_64.zip SHA256SUMS
```

Security review records for every release are indexed in `docs/README.md` (in the source
repository), including the latest pre-release audit in `docs/security-review-2026-12-06-060.md`.
