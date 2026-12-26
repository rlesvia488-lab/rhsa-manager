# RHSA Manager

One jar (Java 21, Spring Boot 3 and React) that takes the weekly **Qualys Excel file**, checks every server over **SSH** with dnf/yum and
rpm to see whether each vulnerability is really present or fixed (Red Hat advisories, Apache, Tomcat, WSO2, Spring Boot, Java
libraries), keeps the **history** of every server, points out what **doesn't look right**, patches Red Hat packages in maintenance
windows, and produces a report **with proof**. It works without internet and with VMs that are rebuilt every week.

**Download:** the ready jar, frontend and backend in one file, is under *Releases*. Also there: the pages alone, for nginx.

**Running it? Read [HANDOVER.md](HANDOVER.md).** This file is for changing it.

```
Weekly Excel ─┐                    Vault ─► keys
Red Hat data ─┼► Import ─► DB ◄─ SSH (key 1 → key 2 → manual) ─► dnf, rpm ─► proof ─► report (Excel, HTML, CSV, ZIP)
Fix rules ────┘      └► match with earlier weeks ─► dashboard, alerts, 3D view
```

## How it works

| Step | Code |
|---|---|
| **Import** | `ingest/`. Hosts matched by IP; a new IP with a known hostname is the same server, rebuilt. Rows without an RHSA are kept as `QID-<qid>`. Information-only, already fixed and Windows rows are left out |
| **File types** | `ingest/FileKinds`, `ingest/Rounds`. HO, HA and VH files of one week are one round; each file speaks only for its own type |
| **Red Hat data** | `catalog/`. OVAL v2 or CSAF: advisory → fixed package versions |
| **Collect** | `resources/collect/*.sh`, sent over SSH on every check and run as the SSH user. Read-only |
| **Decide** | `verify/Decider`. Pure function: facts in, `FIXED`, `VULNERABLE` or `UNKNOWN` out. `rpm/Evr` orders versions as rpm does |
| **Fix rules** | `rules/`. QID or CVE → component and fixed version per branch |
| **Patch** | `verify/HostWorker`. Security fixes only: a dry run first (`patch/PatchPlan` refuses removals and downgrades), then by advisory or at exactly the fixed version, then services and ports are compared (`patch/ServiceWatch`) and the server is checked again |
| **Proof** | `proof/`. Append-only, hash-chained per finding; a new record only when the answer or the VM build changes |
| **Rebuilds** | A new machine id or new host keys = new build. A fix lost in a rebuild sets `lostInBuild` and `timesReturned` |
| **History** | `history/`. What each weekly file said per finding (`finding_occurrence`) and every change per server (`host_event`); `web/FleetController` compares two files |
| **Alerts** | `alerts/`. *Doesn't look right*: pure rules over the findings of one server, recomputed after every import and check |
| **SSH or by hand** | `fleet/ReachService`. Servers with a real name are never contacted and get a manual task. What Qualys says about them is applied in `ImportService.onlyQualysKnows` |
| **Trigram and environment** | `fleet/`. By hand > Excel columns > Qualys tags > host name rules |
| **Available updates** | `updates/`. Reads `check-update` and `updateinfo` |
| **Vault** | `vault/`. AppRole or token, namespace, KV 1 and 2; SSH keys in memory, database login at the start |
| **Sign-in** | `login/`. WSO2 Identity Server over OpenID Connect (code flow with PKCE), set at run time, next to one local administrator. `WsoLogin.isAdmin` is asked on every request for the settings; rules in `security/SecurityConfig` |
| **Live view** | `live/` keeps the open connections in memory; the page polls `/api/live`. `frontend/src/fleet/scene.js` draws it with three.js |
| **Demo** | `demo/`. `rhsa.demo=true` replaces the SSH connector with simulated servers, which the tests use as well |
| **Manual checks** | One task per host and reason, closed automatically once the automation succeeds |

### SSH key fallback
1. Try the key that worked last time (`KEY1` the first time).
2. Key rejected or unreadable → try the other key.
3. Both rejected → `NO_KEY_ACCESS` → manual checks.
4. Network failure or timeout → retried twice, then `UNREACHABLE` → manual checks. The other key is **not** tried, because it can't fix a network problem.
5. Server host key changed → `HOST_KEY_MISMATCH` → manual checks. A changed key is accepted only inside `rhsa.ssh.rebuild-windows` or after a person confirms it; both are logged.

Every attempt (host, key, outcome, message) is stored and shown on the host page.

### Default schedule (`rhsa.schedule.*`)
| When | Job |
|---|---|
| every minute | import new files from the inbox (followed by a verify of all hosts) |
| daily 06:00 | verify all hosts |
| every 15 min | patch the groups that are inside their maintenance window; re-check rebooted hosts |
| Friday 16:00 | report, emailed |

Only one verify or patch run touches the servers at a time, with 50 hosts in parallel (`rhsa.ssh.concurrency`).

## Patch groups – **set these before going live**
Out of the box **nothing is patched automatically**: the `default` group has `auto-patch: false`. Checking and
reporting run regardless. Add groups in `/etc/rhsa-manager/application.yml`:

```yaml
rhsa:
  patch:
    groups:
      - name: dev
        hostname-pattern: ".*(dev|tst).*"
        auto-patch: true
        auto-reboot: true
        windows: ["MON-FRI 22:00-02:00"]
      - name: prod
        ip-prefix: "10.20."
        auto-patch: true
        auto-reboot: true
        windows: ["SAT 22:00-04:00"]
      - name: default
        auto-patch: false
```
A host goes into the first group that matches. In the UI you can pin a host to a group by hand. The "Patch now" buttons in the UI ignore windows.

## Install on the VM
Needs Java 21 (`dnf install java-21-openjdk-headless`).

```bash
sudo ./deploy/install.sh
sudo vi /etc/rhsa-manager/rhsa-manager.env      # local admin password, SSH user, key paths
sudo systemctl enable --now rhsa-manager
```
Then open `http://<vm>:8080`. For HTTPS, or to serve the pages from nginx with the jar as backend: `sudo ./deploy/install-nginx.sh`.

Sign in as the local administrator and set up WSO2 for everybody else: [HANDOVER.md](HANDOVER.md#sign-in-with-wso2).

The two private keys come from Vault ([Vault setup](#vault-setup)) or from `/opt/rhsa-manager/keys/key1` and `key2`. To patch, the SSH user needs sudo for the
commands in `deploy/sudoers-rhsa`. Being allowed to run `dnf` through sudo is effectively root, so treat the two private keys
as root credentials.

## Vault setup
The app reads two things from HashiCorp Vault: the **SSH keys** and the **database login**. The same guide is in the app under
**Settings, Vault, How to set up Vault**, where it shows the paths and names you entered.

### 1. Create the secrets
In the key/value (KV) engine. In the Vault console: open the engine `secret`, **Create secret**, enter the path (`rhsa/ssh-key-1`), then add
one line per variable. The paths and names below are suggestions. Others work too, but Vault and the page must match exactly, capitals included.

| Secret path | Variable | Value | Field in Settings, Vault |
|---|---|---|---|
| `secret/rhsa/ssh-key-1` | `private_key` | The whole private key, with its BEGIN and END lines | First key: Field with the private key |
| | `passphrase` | Passphrase, only if the key has one | First key: Field with its passphrase |
| | `username` | SSH user on the servers. Optional, `RHSA_SSH_USER` is used without it | Field with the SSH user name |
| `secret/rhsa/ssh-key-2` | `private_key` | The second private key | Second key: Field with the private key |
| | `passphrase` | Passphrase, only if the key has one | Second key: Field with its passphrase |
| `secret/rhsa/db` | `username` | PostgreSQL user | Database login: Field with the user name |
| | `password` | PostgreSQL password | Database login: Field with the password |

- Leave out a variable you do not need, and leave its field on the page empty. An empty variable gives an error.
- Do not write `data/` in a path on the page. The app adds it for KV version 2.
- The server, port, name and encryption of the database are entered on the page. They are not read from Vault.

The same with commands. `@file` reads a file and `-` asks for the value, so nothing secret stays in the shell history:

```bash
vault kv put   -mount=secret rhsa/ssh-key-1 private_key=@key1 username=rhsa
vault kv patch -mount=secret rhsa/ssh-key-1 passphrase=-     # only if the key has one; type it, Enter, Ctrl+D
vault kv put   -mount=secret rhsa/ssh-key-2 private_key=@key2
vault kv put   -mount=secret rhsa/db username=rhsa password=-
```

### 2. Let the app read them
Save this policy as `rhsa-manager`. For KV version 1, leave out `data/`.

```hcl
path "secret/data/rhsa/*" {
  capabilities = ["read"]
}
```

Then create an AppRole with it. The app signs in many times, so the secret ID must not be limited to a number of uses.
Here it lasts 90 days (2160h); after that, enter a new one.

```bash
vault auth enable approle          # once, if it is not on yet
vault write auth/approle/role/rhsa-manager \
  token_policies=rhsa-manager token_ttl=1h token_num_uses=0 \
  secret_id_num_uses=0 secret_id_ttl=2160h
vault read auth/approle/role/rhsa-manager/role-id
vault write -f auth/approle/role/rhsa-manager/secret-id
```

With a namespace, do all of this inside that namespace.

### 3. Enter the login
On the page **Settings, Vault**, or as a variable in `/etc/rhsa-manager/rhsa-manager.env`. The variable wins over the page and needs a restart.

| Field on the page | Variable | Value |
|---|---|---|
| Address (URL) | `RHSA_VAULT_ADDR` | `https://vault.example.local` |
| Namespace | `RHSA_VAULT_NAMESPACE` | Empty when you have none |
| Role ID | `RHSA_VAULT_ROLE_ID` | From step 2 |
| Secret ID | `RHSA_VAULT_SECRET_ID` | From step 2 |
| Token | `RHSA_VAULT_TOKEN` | Instead of role ID and secret ID |
| Bearer token for a gateway | `RHSA_VAULT_GATEWAY_TOKEN` | Only if a gateway in front of Vault asks for it |

The switches, secret paths and field names are set on the page only.

### 4. Switch it on
1. Turn on the switches for the connection, the SSH keys and the database.
2. **Test without saving** signs in, reads each secret and opens the database.
3. **Save**. SSH keys are used at once. The database login needs a restart of the app.

## Build
```bash
mvn clean package          # builds the React UI into the jar and runs all tests
java -jar target/rhsa-manager.jar --rhsa.data-dir=./data   # local run; needs RHSA_ADMIN_PASSWORD set
java -jar target/rhsa-manager.jar --rhsa.data-dir=./demo --rhsa.demo=true   # made-up fleet, no real server is contacted
```
`mvn package` also writes `target/rhsa-manager-web.zip`, the pages alone.
For UI work: `cd frontend && npm run dev` (proxies /api to :8080).

## Configuration reference
Everything is in `src/main/resources/application.yml`. You can override any value with an env var or with
`/etc/rhsa-manager/application.yml`. The remote commands themselves are configurable (`rhsa.commands.*`), for example
to drop `--refresh` if your Satellite is slow.

### Variables in `/etc/rhsa-manager/rhsa-manager.env`
| Variable | Default | What it is | From Vault instead? |
|---|---|---|---|
| `RHSA_PORT` | `8080` | Port of the app | |
| `RHSA_BIND` | `0.0.0.0` | `127.0.0.1` behind nginx | |
| `RHSA_BEHIND_PROXY` | `none` | `native` behind nginx | |
| `RHSA_DATA_DIR` | `/opt/rhsa-manager/data` | Data folder | |
| `RHSA_ADMIN_USER` | `admin` | Local administrator | No |
| `RHSA_ADMIN_PASSWORD` | none, required | Its password | No |
| `RHSA_SSH_USER` | `rhsa` | SSH user on the servers | Yes |
| `RHSA_SSH_KEY1_PATH`, `RHSA_SSH_KEY2_PATH` | `/opt/rhsa-manager/keys/key1`, `key2` | Private key files | Yes |
| `RHSA_SSH_KEY1_PASSPHRASE`, `RHSA_SSH_KEY2_PASSPHRASE` | empty | Their passphrases | Yes |
| `RHSA_DB_URL` | built-in H2 file | `jdbc:postgresql://db.example.local:5432/rhsa` for PostgreSQL | No, entered on the page |
| `RHSA_DB_USER`, `RHSA_DB_PASSWORD` | `rhsa` | Database login | Yes |
| `RHSA_VAULT_*` | empty | Vault login, see [Vault setup](#3-enter-the-login) | |
| `RHSA_WSO_ADDR`, `RHSA_WSO_CLIENT_ID`, `RHSA_WSO_CLIENT_SECRET`, `RHSA_WSO_ADMINS` | empty | WSO2 sign-in; also under Settings, Sign-in | No |
| `RHSA_SMTP_HOST`, `RHSA_SMTP_PORT`, `RHSA_SMTP_USER`, `RHSA_SMTP_PASSWORD` | port `25` | Mail server for the report | No |
| `RHSA_REPORT_EMAIL_TO`, `RHSA_REPORT_EMAIL_FROM` | from `rhsa-manager@localhost` | Who gets the report | |

The database is an embedded H2 file in `data/db/` by default.
