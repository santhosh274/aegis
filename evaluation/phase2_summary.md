# AEGIS Phase 2 Evaluation Summary

Lab: Metasploitable2 (host-only, 192.168.56.101) with DVWA.
All probes are bounded and benign (echo nonces, boolean pairs,
tiny candidate lists). Every finding requires independent
corroboration before it can be graded Confirmed.

## Web module (DVWA, security Low = vulnerable, High = patched)

| Class | Adapter claim | Independent corroborator | Grade | Verify |
|---|---|---|---|---|
| SQL injection | extra rows from OR probe | boolean pair differential, fresh session | Confirmed | High: verified_closed, Low: reopened |
| Command injection | echo nonce via `;` | echo nonce via `&&`, fresh session/nonce | Confirmed | High: verified_closed, Low: reopened |
| Weak credential | bounded candidate accepted | fresh-session main login | Confirmed | Reopened at High too: level toggle does not change the weak password |

## Network module (Metasploitable2)

| Service | Adapter claim | Independent corroborator | Grade |
|---|---|---|---|
| Telnet (23) | weak credential + echo nonce | fresh login, `id` uid | Confirmed |
| distccd (3632, CVE-2004-2687) | echo nonce via command execution | fresh connection, `id` uid | Confirmed |
| NFS/RPC (111/2049) | NFS+MOUNT registered with rpcbind | MOUNT export list (`/` exported) | Confirmed |
| FTP (21) | anonymous login accepted | fresh session SYST/PWD | Confirmed |

## Orchestration and regression hardening

- Concurrent multi-host runner with bounded workers and per-host
  failure isolation; unreachable hosts grade needs_human_review /
  suspected, never Confirmed.
- Regression stability filter: a new exposure must appear in two
  consecutive post-remediation scans before regression_detected;
  transient one-scan exposures yield verified_closed.

## Test suite

60 tests passing (Phase 1 baseline was 36).

## Honest limits

- Single lab host for live network/web validation; multi-host
  failure isolation tested with unreachable scope hosts.
- Patch simulation uses DVWA security levels and firewall blocks,
  not real vendor patches.
- Java RMI and Samba adapters not yet implemented.
