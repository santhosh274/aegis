# AEGIS VAPT Assessment Report

- **Target:** 192.168.56.101 (Metasploitable2 + DVWA, isolated VirtualBox host-only lab)
- **Date:** 29 December 2026, 18:19 IST
- **Method:** AEGIS MAPE-K-V pipelines - scope-gated adapter claim, independent fresh-session corroboration, confidence grading
- **Result:** 9/9 checks Confirmed

## Summary

| # | Finding | Severity | Confidence | Verdict |
| --- | --- | --- | --- |
| 1 | SQL injection in DVWA id parameter | Critical | confirmed |
| 2 | Command injection in DVWA ip parameter | Critical | confirmed |
| 3 | Weak/default credential in DVWA | High | confirmed |
| 4 | Weak Telnet credential | High | confirmed |
| 5 | distccd command execution (CVE-2004-2687) | Critical | confirmed |
| 6 | NFS export exposure | High | confirmed |
| 7 | FTP anonymous access | Medium | confirmed |
| 8 | Samba anonymous SMB session | Medium | confirmed |
| 9 | MySQL weak credential | Critical | confirmed |

## Findings

### 1. SQL injection in DVWA id parameter

- **Severity:** Critical  
- **Confidence:** confirmed  
- **Claim:** id parameter allows SQL injection exposing extra user rows
- **Verdict:** -  
- **Evidence:** baseline id=1 rows=1; injection probe rows=5; extra_rows=4
- **Corroboration (sqli_validation, supports):** boolean pair differential observed: true_rows=1 false_rows=0
- **Remediation:** Use parameterized queries / prepared statements; least-privilege DB account.

### 2. Command injection in DVWA ip parameter

- **Severity:** Critical  
- **Confidence:** confirmed  
- **Claim:** ip parameter allows shell command injection
- **Verdict:** -  
- **Evidence:** echo nonce observed via semicolon separator
- **Corroboration (cmdi_validation, supports):** echo nonce observed via && separator in independent session
- **Remediation:** Never pass user input to a shell; allowlist-validate and use safe APIs.

### 3. Weak/default credential in DVWA

- **Severity:** High  
- **Confidence:** confirmed  
- **Claim:** bounded candidate credential accepted
- **Verdict:** -  
- **Evidence:** weak credential accepted for user 'admin' after bounded candidate check
- **Corroboration (auth_validation, supports):** independent login as 'admin' reached authenticated page
- **Remediation:** Enforce strong unique passwords; lockout/rate-limit login; MFA where possible.

### 4. Weak Telnet credential

- **Severity:** High  
- **Confidence:** confirmed  
- **Claim:** bounded candidate credential accepted over Telnet
- **Verdict:** -  
- **Evidence:** weak telnet credential accepted for 'msfadmin'; echo nonce observed
- **Corroboration (telnet_validation, supports):** independent telnet session as 'msfadmin' returned uid
- **Remediation:** Disable Telnet; use SSH with key authentication.

### 5. distccd command execution (CVE-2004-2687)

- **Severity:** Critical  
- **Confidence:** confirmed  
- **Claim:** unauthenticated distccd executes supplied command
- **Verdict:** -  
- **Evidence:** echo nonce observed via distccd command execution
- **Corroboration (distcc_validation, supports):** independent distccd id returned uid
- **Remediation:** Disable distccd or bind to trusted hosts only; patch CVE-2004-2687.

### 6. NFS export exposure

- **Severity:** High  
- **Confidence:** confirmed  
- **Claim:** NFS/MOUNT registered and export list readable
- **Verdict:** -  
- **Evidence:** NFS and MOUNT programs registered with rpcbind
- **Corroboration (nfs_validation, supports):** MOUNT export list returned 1 export(s): /
- **Remediation:** Restrict NFS exports to specific hosts, read-only, root_squash; never export /.

### 7. FTP anonymous access

- **Severity:** Medium  
- **Confidence:** confirmed  
- **Claim:** anonymous FTP login accepted
- **Verdict:** -  
- **Evidence:** anonymous FTP login accepted; working directory /
- **Corroboration (ftp_validation, supports):** independent anonymous session reached /; SYST replied; listing entries=0
- **Remediation:** Disable anonymous FTP; use SFTP/FTPS with authenticated accounts.

### 8. Samba anonymous SMB session

- **Severity:** Medium  
- **Confidence:** confirmed  
- **Claim:** anonymous SMB session accepted (SMB1)
- **Verdict:** -  
- **Evidence:** anonymous SMB session accepted (dialect_index=0, uid=100)
- **Corroboration (samba_validation, supports):** independent anonymous SMB session accepted (dialect_index=0, uid=100)
- **Remediation:** Disable SMB1 and anonymous sessions; require authenticated SMB2/3.

### 9. MySQL weak credential

- **Severity:** Critical  
- **Confidence:** confirmed  
- **Claim:** bounded weak MySQL credential accepted
- **Verdict:** -  
- **Evidence:** weak MySQL credential accepted: root with empty password (server 5.0.51a-3ubuntu5)
- **Corroboration (mysql_validation, supports):** independent MySQL login as root (empty password) with PING ok (server 5.0.51a-3ubuntu5)
- **Remediation:** Set a strong root password, remove anonymous users, bind MySQL to localhost/trusted hosts.

## Notes

- Lab target only; all probes bounded and scope-gated (lab_mode + allowlist).
- Java RMI was checked and is not present in this lab image; no RMI finding is claimed.
- AEGIS is an ongoing research prototype; this report covers its current probe set, not a full manual VAPT of every service.
