# F5 BIG-IP automation plugin — management API only (iControl REST + two SOAP reads)

TLM automation plugin for F5 BIG-IP LTM that talks to the device **only through its management API**
on 443: iControl REST for everything, plus two read-only iControl SOAP exports for the PEMs REST cannot
return (the CSR, and certificate PEMs). No SSH, no Advanced shell, no Python or bash on the BIG-IP, and
no `/mgmt/tm/util/*` endpoint (the REST "shell" utilities). Based on DigiCert's SSH plugin
([product-solutions, F5 multi-auth 1.1.1](https://github.com/digicert/product-solutions/tree/master/TrustLifeCycleManager/Integrations/F5-Big-IP/extensibility-custom-plugins)),
with its device scripts rewritten as API calls. Like that plugin, the **key and CSR are generated on the
BIG-IP** and the private key never leaves it.

Version **1.2.1**. 33 unit tests against an in-process fake BIG-IP. Run through TLM against a real
BIG-IP (TMOS 17.1): discovery, and a full renewal (key and CSR on the BIG-IP, DigiCert-issued certificate
installed into the client-ssl profile, validate). See [Verification status](#verification-status).

> Research project, provided as-is: not an official DigiCert product and not supported by DigiCert
> Support. Test it in your own lab and maintain it yourself. See the repository README.

## Why

The SSH plugin, and DigiCert's built-in F5 connector, need an **Administrator** account with
**Advanced shell**, so whoever controls the connector can act as root-equivalent on the F5. This
plugin needs no shell at all, and it can run with two **non-administrator** accounts. Neither of
those roles can use Advanced shell or `/mgmt/tm/util/bash`, so the most the plugin's credentials
can do on the BIG-IP is what those roles allow.

| | SSH plugin / built-in connector | this plugin |
|---|---|---|
| Transport | SSH (22) + REST (443) | REST + 2 read-only SOAP calls, both on 443 |
| BIG-IP account | Administrator + Advanced shell | Certificate Manager + Manager (or Administrator) |
| Runs on the BIG-IP | Python scripts, tmsh, bash | nothing; API calls only |
| Works in Appliance Mode | no | expected yes (untested) |
| Management TLS | trust-all | SHA-256 pinning (optional, recommended) |

## What changes compared with the SSH plugin

The end state on the BIG-IP is the same: same object names, same profile changes, same save and
HA sync. How it gets there, and a few edge cases, differ:

| Operation | SSH plugin | This plugin | Why |
|---|---|---|---|
| Generate CSR | `tmsh create sys crypto key … gen-csr`, then `tmsh list sys crypto csr` | REST `POST sys/crypto/key` and a separate `POST sys/crypto/csr` named `<name>.csr`; the PEM is read with SOAP `certificate_request_export_to_pem` | REST has no PEM property or download for a CSR. SOAP only exports CSR objects named `<id>.csr`, so the CSR is not made with the key's `gen-csr` option (which names it after the key) |
| FIPS / netHSM key storage | supported; falls back to normal if the BIG-IP has none | same | |
| CSR subject | CN + O, OU, C, ST, L, email | same fields | the BIG-IP fills in **C=US** when the request has no country (seen on 17.1), as tmsh does |
| Discovery: certificate PEM | `find` + `cat` in `/config/filestore`, cert + chain | SOAP `certificate_export_to_pem`, cert + chain, in batches of 50; TLS handshake from the Sensor only as a fallback | REST exposes certificate metadata only. **Limit:** SOAP cannot export a certificate object named without `.crt` (imported by hand); such rows need the TLS fallback (2 of 136 rows in testing) |
| Discovery: cipher list | `tmm --clientciphers` | not reported | no API equivalent |
| Install: certificate files | `echo '<PEM>' > /var/tmp/...` + `install … from-local-file` | file-transfer upload + `sourcePath` install; only public data is uploaded | |
| Install: profile change | `tmsh` CLI transaction (TMOS ≥ 14) | iControl REST transaction | |
| Install: failure | orphan objects may stay | the certificate objects this run created are **deleted again**; the key stays for a retry | the certificate installs (with their fallback forms) run before the profile transaction, so a failure is undone by deleting them |
| Install: "create new profile" | `tmsh list … \| sed … ` + `load sys config merge` (non-default properties only) | GET the profile, drop identity / `*Reference` fields **and every property equal to the parent's**, POST the copy | keeps inherited values inherited |
| Validate | cert-key-chain entry named after the flow, else server-ssl profiles; returns cert + chain from the filestore | same lookup; returns cert + chain over SOAP (TLS handshake if SOAP is unavailable) | |
| Chain object | first intermediate only | **all** intermediates, self-signed root dropped | correct for 3-tier chains |
| HA peers / partitions | an error fails the refresh | a missing permission reports none; any other error (unreachable…) fails the refresh | |
| HA peer list | devices in the device trust group, plus the floating IP | every device in `cm/device`, plus the floating IP | |
| Client-side profiles | profiles bound with context `clientside` | context `clientside` **and** `all` | a client-ssl profile bound with context `all` also counts, so such a VIP shows SSL state 1 |

## Known limits and risks

- **iControl SOAP is deprecated** (since TMOS 11.6). It still ships and works in 17.x and 21.x, but F5
  could remove it, and hardened systems may restrict it. Without it, the CSR cannot be read back
  without the Administrator shell. Test connection checks SOAP, so a missing SOAP shows up at set-up.
- **Certificates named without `.crt`** (imported by hand) cannot be exported over SOAP; discovery then
  needs the TLS fallback from the Sensor to the VIP, and logs the VIP and certificate when that fails too.
- **Cipher discovery** is not reported (no API equivalent of `tmm --clientciphers`).
- **SOAP private-key export (open):** whether a Certificate Manager account can call
  `key_export_to_pem` is not yet tested. The plugin never calls it, but stolen credentials could.
- **Pinning is optional.** Leave the fingerprint blank and the plugin accepts any management
  certificate (with a warning). Set it in every production connector.

## Setting up the BIG-IP accounts

Two options. Use **A** for least privilege, **B** for a quick lab.

### A. Least privilege: two accounts, no Administrator

| Account | TMOS role | Plus | Used for |
|---|---|---|---|
| `tlm-certs` (connector **Username**) | **Certificate Manager** on the partition(s) | custom iControl REST role allowing `POST /mgmt/shared/file-transfer/uploads/*` | creating keys and CSRs, uploading and installing certificates, the two SOAP exports |
| `tlm-ltm` (connector **Profile account**) | **Manager** on the partition(s) | — | client-ssl / server-ssl profiles, virtual servers, save, config-sync |

Why two: Certificate Manager can write certificates and keys but not profiles; Manager can write
profiles and virtual servers but not certificates (F5 user roles, TMOS 17.0). And a Certificate
Manager cannot upload over REST without the extra REST role (F5 bug **942521**, no fix).

**What one role alone can do (verified on TMOS 17.1):**

| Role (Terminal Access Disabled) | Renewal works alone? | Why |
|---|---|---|
| Administrator | **yes** | REST, upload and SOAP all allowed. No SSH, no interactive shell, but `util/bash` over REST is still possible for this role |
| Manager | no | upload refused (`Authorization failed … file-transfer/uploads`) and SOAP refused (`does not have access to action (certificate management)`), so no key, CSR or certificate |
| Certificate Manager | no (expected) | cannot change profiles; use it with a Manager profile account |

Setting up a user, learned the hard way:
- A user created by an administrator starts with an **expired password**. Log in once in the GUI and
  change it **before** TLM uses it.
- Failed REST logins trigger iControl REST's **own lockout** ("Maximum number of login attempts
  exceeded"). It is separate from TMOS: unlocking the user in the GUI does not clear it; it expires on its
  own. Stop TLM from retrying until the password is fixed.
- Give the user its **final role before its first SOAP call**. SOAP caches a user's rights: after a role
  change from Manager to Administrator, SOAP kept refusing that user (still refused after more than
  15 minutes), while a fresh Administrator user worked at once.

**SOAP and least privilege (not yet verified):** iControl SOAP is limited by the account's TMOS role,
but it also offers `key_export_to_pem`. The plugin never calls it. Before relying on the
least-privilege story, check on the lab that Certificate Manager can run the two exports the plugin
needs, and whether it can also export a normal-storage private key over SOAP (FIPS / netHSM keys
cannot be exported). If it can, that is part of what those credentials allow.

Create the REST role for the upload endpoint, from a workstation with `curl` and `jq` (idempotent; run
as an Administrator once):

```bash
BIGIP=<mgmt-ip>; ADMIN=admin; read -rsp "admin password: " ADMINPASS; echo
token=$(curl -sk -X POST https://$BIGIP/mgmt/shared/authn/login -H 'Content-Type: application/json' \
  -d "{\"username\":\"$ADMIN\",\"password\":\"$ADMINPASS\",\"loginProviderName\":\"tmos\"}" | jq -r .token.token)
H=(-H "X-F5-Auth-Token: $token" -H 'Content-Type: application/json')

# 1. resource group: POST to the upload endpoint only
rg=$(curl -sk "${H[@]}" https://$BIGIP/mgmt/shared/authz/resource-groups \
  | jq -r '.items[]? | select(.name=="tlm-file-upload") | .id')
[ -z "$rg" ] && rg=$(curl -sk "${H[@]}" -X POST https://$BIGIP/mgmt/shared/authz/resource-groups \
  -d '{"name":"tlm-file-upload","resources":[{"resourceMask":"/mgmt/shared/file-transfer/uploads/*","restMethod":"POST"}]}' | jq -r .id)

# 2. REST role bound to it, with the certificate account as its only user (replace tlm-certs below
#    with your certificate account's user name)
curl -sk "${H[@]}" -X POST https://$BIGIP/mgmt/shared/authz/roles \
  -d "{\"name\":\"tlm-file-upload\",\"resourceGroupReferences\":[{\"link\":\"https://localhost/mgmt/shared/authz/resource-groups/$rg\"}],
       \"userReferences\":[{\"link\":\"https://localhost/mgmt/shared/authz/users/tlm-certs\"}]}" | jq .name
```

Create the TMOS users with tmsh or the GUI (role per partition, Terminal Access **Disabled**). A
user created through `/mgmt/shared/authz/users` starts with an expired password and the `guest`
role; fix both with one `PATCH /mgmt/tm/auth/user/<name>` setting `password` and `partitionAccess`.

Things to know:

- **REST roles work for local users only**, not RADIUS / LDAP / TACACS+ users (F5 DevCentral,
  iControl REST fine-grained RBAC). Remote-auth customers need local accounts for this plugin, or
  option B.
- From TMOS 13.1 a new local user is added automatically to `iControl_REST_API_User`. That role grants
  REST *access*; what the user can *change* under `/mgmt/tm` is still decided by their TMOS role.
- The REST role lives in the REST framework's own storage. Configure it **on each unit of an HA pair**
  and re-check it after upgrades (not verified whether it is synchronised).

### B. Lab: one Administrator account

Put an Administrator in **Username** and leave the profile account blank. Terminal Access can be
**Disabled**: the plugin never opens a shell. Create the user directly as Administrator (partition
**All**) rather than changing an existing user's role, because SOAP may keep the old role cached. This removes SSH and the shell from the picture, but an
Administrator can still reach `/mgmt/tm/util/bash` over REST, so it is not least privilege.

## Connector fields

| Field | Notes |
|---|---|
| Managing Sensor | needs HTTPS to the management address; TLS to the virtual servers only for the discovery fallback |
| Management IP / Port | 443, or 8443 on single-NIC BIG-IPs |
| Credentials source | direct input, or a secrets manager (BeyondTrust, CyberArk, Delinea): the password fields then hold vault references |
| Username / Password | the certificate account (option A) or the Administrator (option B) |
| Profile account username / password | optional second account for profile and virtual server changes, save and HA sync |
| Client-ssl profile handling | **Update existing profile** (default) or **Create new profile** (copy, bind the copy, unbind the original) |
| Update server-ssl profiles | repoint server-ssl profiles on the virtual server that carry the certificate being replaced |
| Fall back to served certificates during discovery | when a certificate cannot be exported over SOAP, read it with a TLS handshake from the Sensor (default Yes) |
| Enable HA group sync | `config-sync to-group <sync-failover group>` after generate CSR and after install, on HA pairs only |
| Management certificate SHA-256 fingerprint | pins the BIG-IP management certificate; optional but strongly recommended (blank = any certificate accepted, with a warning in the log); a value that is not 64 hex digits is rejected |
| Login provider | default `tmos` |

Get the fingerprint to pin:

```bash
openssl s_client -connect <mgmt-ip>:443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

## How each operation runs

| Operation | Account | Calls (REST unless marked SOAP) |
|---|---|---|
| Test connection | both | login; `GET sys/version`; upload probe (`tlm-connection-probe`); `GET sys/file/ssl-cert`; SOAP export of `/Common/default.crt`; `GET ltm/virtual`, `ltm/profile/client-ssl`. Each failure is returned to TLM and written to the Sensor log with the BIG-IP's message |
| Refresh | profile, certificate (SOAP) | `sys/version`, `sys/global-settings`, `auth/partition`, `cm/device`, `net/self`, `ltm/virtual?expandSubcollections=true`, `ltm/profile/client-ssl`, `ltm/profile/server-ssl`; SOAP `certificate_export_to_pem` of every bound cert and chain; TLS handshakes only for what SOAP could not return |
| Generate CSR | certificate | `POST sys/crypto/key` (`<name>.key`, RSA size or EC curve, security type), `POST sys/crypto/csr` (`<name>.csr`), SOAP `certificate_request_export_to_pem("/<partition>/<name>")` |
| | profile | `sys/config` save and optional config-sync, as the SSH plugin does (the key must survive a reboot and reach the peer) |
| Install | certificate | check the key `<name>.key` is on the BIG-IP; upload + install certificate and chain (`sys/crypto/cert` with `sourcePath`, falling back to `sys/file/ssl-cert`, then the legacy `command: install`) |
| | profile | one transaction: update the client-ssl profile, or create one and repoint the virtual server; repoint matching server-ssl profiles. On failure the new cert objects are deleted. Then `sys/config` save and optional config-sync |
| Validate | both | find the binding (client-ssl entry named after the flow or pointing at its cert, else server-ssl); SOAP export of cert + chain, checked against the BIG-IP's fingerprint |

All objects are named as the SSH plugin names them: `<cn>_<flowdate>_<flowid8>.key|.crt`,
chain `ica_<name>.crt` or the shared `ica-digicert-<serial>.crt`.

## Verification status

**Tested (33 unit tests, fake BIG-IP over HTTP, with real key pairs and CSRs on the fake device):**
test connection, including the upload-role and SOAP refusals and a malformed fingerprint; generate CSR on the device for RSA, EC,
FIPS (and the fallback to normal), SANs and subject, and a re-run reusing the key; install in update
mode with server-ssl repoint, on an unsecured VIP, in create mode (inherited properties stay
inherited), with the `sys/file` fallback, split across two accounts, with HA sync, from a different
Sensor than the CSR, with the key missing (nothing written) and with a failed transaction (new cert
objects removed); validate, validate through a server-ssl profile, validate-not-bound; refresh with
PEMs over SOAP, the TLS fallback when SOAP is refused, SNI, skipped IPv6 VIPs, and an unreachable
BIG-IP; that profile writes only happen inside a transaction; that no key file is uploaded, no SOAP
key call and no `/mgmt/tm/util` call is ever made.

**Verified on a real BIG-IP (TMOS 17.1.0, admin account):**
management-certificate pinning (and the refusal with a wrong fingerprint); a read-only run against a
BIG-IP with ~140 virtual servers and ~1,800 client-ssl profiles (list calls take ~6 s each, so allow
generous timeouts); REST returns no PEM for `sys/crypto/cert`, `sys/file/ssl-cert`, `sys/crypto/csr` or
`sys/file/ssl-csr`; SOAP `certificate_export_to_pem` returns certificate PEMs; a key created over REST
plus a separate CSR named `<key>.csr` exports over SOAP as a valid PEM CSR for that key; a CSR made with
the key's `gen-csr` option cannot be exported.

**Verified through TLM (same BIG-IP):**
- Discovery: **the same certificate rows as DigiCert's SSH-based plugin** (136 of 136); all but 2 with
  contents. The 2 without are certificate objects named without `.crt`, which SOAP cannot export, and the
  test Sensor could not reach those VIPs for the TLS fallback.
- Renewal of a test virtual server with an Administrator account: key and CSR created on the BIG-IP,
  DigiCert certificate issued, installed with its chain into the existing client-ssl profile, config
  saved, validate OK.
- Roles: see the table under "Setting up the BIG-IP accounts".

**Not yet verified on a real BIG-IP, in order of risk:**

1. A renewal with an Administrator user that has Terminal Access disabled (connection checks pass; the
   renewal itself is next), and the audit log showing no `util bash`.
2. That Certificate Manager + upload REST role can create keys and CSRs and use the two SOAP exports, and
   what else SOAP lets that role do (`key_export_to_pem`); that Manager may save and config-sync.
3. The REST property names for the key (`securityType`, `curveName`) and CSR (`subjectAlternativeName`,
   `emailAddress`) on every TMOS version; FIPS / netHSM on real hardware.
4. Create mode and an unsecured VIP through TLM: whether the cleaned profile copy is accepted on `POST`.
5. An HA pair (config-sync after generate CSR and after install), and IPv6 VIPs (skipped, as upstream).

## Testing in a lab

Two harnesses in `devtools/` run the plugin's real code against a BIG-IP without TLM. Put the
connection details in `devtools/.env` (copy `.env.example`; it is gitignored):

```bash
set -a; . devtools/.env; set +a
export F5_VIP_FILTER=192.0.2.10:8440-8450        # required: the only VIPs the harnesses may touch
JAR=target/f5-bigip-rest-automation-plugin-1.2.1.jar
javac -cp $JAR -d /tmp/lab devtools/LabSmoke.java devtools/LabInstall.java devtools/LabGuard.java
java -cp $JAR:/tmp/lab LabSmoke                                  # read-only (plus a 6-byte upload probe)
java -cp $JAR:/tmp/lab LabInstall /Common/<lab_vs> update        # dry run: prints the plan
java -cp $JAR:/tmp/lab LabInstall /Common/<lab_vs> update --execute
```

- `F5_VIP_FILTER` limits TLS handshakes and writes to your own VIPs, which matters on a shared BIG-IP.
  `LabInstall` refuses update mode for a profile any other virtual server uses, and saves the virtual
  server and profile JSON to `devtools/lab-backup/` (gitignored) before writing.
- `LabInstall` signs the CSR with a throwaway CA: the result is not publicly trusted. Use a dedicated lab
  virtual server.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `UNREACHABLE … Cannot reach the BIG-IP` | Sensor has no route, wrong port, or fingerprint mismatch | 443 vs 8443; check the fingerprint; check routing from the Sensor |
| `UNAUTHORIZED … Authentication failed` | wrong password, wrong login provider | a remote-auth user needs a remote role mapping on the BIG-IP |
| `Password expired` at login | new users start with an expired password | log in once in the GUI and change it before TLM uses the user |
| `Maximum number of login attempts exceeded` | iControl REST's own lockout after failed logins | stop TLM retrying; it expires on its own (GUI Unlock does not clear it) |
| `FORBIDDEN … file upload … 942521` | certificate account lacks the upload REST role | create and bind the REST role (above); REST roles work for **local** users only |
| `FORBIDDEN … doesn't have access` on `/mgmt/tm/ltm/...` | account can't change profiles | set a profile account with Manager |
| `Access Denied: … does not have access to action (certificate management)` | the role lacks certificate management (Manager), or SOAP still has the user's **old** role cached after a role change | use Certificate Manager or Administrator; after a role change, use a fresh user |
| `SOAP … failed` / `the account cannot use iControl SOAP` | SOAP refused for the account | check the role; discovery falls back to TLS, but generate CSR needs SOAP |
| `SOAP certificate_request_export_to_pem failed: Not Found` | the CSR object is not named `<name>.csr` | the plugin creates it that way; a CSR made by hand with `gen-csr` can't be exported |
| `Refresh: no certificate contents for <ip:port> … certificate <name>` | the certificate object is named without `.crt` and the Sensor cannot reach the VIP | re-import the certificate with a `.crt` name, or let the Sensor reach the VIP |
| `Could not install certificate … with any known REST form` | none of the three install forms accepted on this TMOS | read the three messages in the error; adjust `BigIpService.installCertificate` |
| `transaction … ended in state …` / `transaction failed` | a queued command was rejected (often create mode's profile copy) | the message names the property; add it to the strip list in `BigIpService.copyProfile` |
| `KEY_NOT_FOUND` | the key made by generate CSR is no longer on the BIG-IP | renew again |
| `CLIENT_SSL_PROFILE_NOT_FOUND` | TLM's thumbprint doesn't match any client-ssl certificate on that virtual server | check the virtual server name and the certificate actually bound |

Logs: the plugin writes to the Sensor's `tpm-wrapper.log`. Test connection logs each error with the
BIG-IP's message.

## Build

Needs JDK 17 and Maven 3.6+.

```bash
mvn -s settings.xml clean package          # runs the 33 tests
mvn -s settings.xml -Pfips clean package   # FIPS build (compiles; not run on a FIPS Sensor yet)
```

Output: `plugin-dist/<version>/f5-bigip-rest-automation-plugin-<version>.zip` (JAR, `plugin-meta.json`,
`configuration.json`). Bump the version in `pom.xml` for every upload to TLM.

## Sources

- F5 bug 942521, Certificate Manager cannot upload via REST: https://cdn.f5.com/product/bugtracker/ID942521.html
- F5 bug 633172, `sys/file/ssl-*` workaround for key and certificate import: https://cdn.f5.com/product/bugtracker/ID633172.html
- iControl REST API reference (`sys/crypto/*`, `sys/file/ssl-cert`): https://clouddocs.f5.com/api/icontrol-rest/
- BIG-IP user roles (TMOS 17.0): https://techdocs.f5.com/en-us/bigip-17-0-0/big-ip-systems-user-account-administration/user-roles.html
- iControl REST fine-grained RBAC: https://community.f5.com/kb/technicalarticles/icontrol-rest-fine-grained-role-based-access-control/287641
- Transactions: https://community.f5.com/kb/technicalarticles/demystifying-icontrol-rest-part-7---understanding-transactions/290328
- File transfer: https://community.f5.com/kb/technicalarticles/demystifying-icontrol-rest-part-5-transferring-files/286689
- No native REST call for CSR PEM: https://community.f5.com/t/how-retrieve-csr-format-pem-via-rest-v14-0-0-1/54163
- iControl SOAP `Management::KeyCertificate`: https://clouddocs.f5.com/api/icontrol-soap/Management__KeyCertificate.html
- `certificate_request_export_to_pem`: https://clouddocs.f5.com/api/icontrol-soap/Management__KeyCertificate__certificate_request_export_to_pem.html
- `certificate_export_to_pem`: https://clouddocs.f5.com/api/icontrol-soap/Management__KeyCertificate__certificate_export_to_pem.html
- iControl SOAP status (deprecated since 11.6, still shipped in 17.x and 21.x): https://clouddocs.f5.com/api/icontrol-soap

## Licence and attribution

Apache License 2.0, see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). This plugin is a derivative of
two Apache-2.0 DigiCert repositories, [`digicert/tlm-plugin-examples`](https://github.com/digicert/tlm-plugin-examples)
and [`digicert/product-solutions`](https://github.com/digicert/product-solutions); `NOTICE` lists what
was taken from each and how it was changed. DigiCert, Trust Lifecycle Manager, F5 and BIG-IP are
trademarks of their owners and are used here only to describe what the plugin works with.
