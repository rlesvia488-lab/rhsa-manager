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

The two private keys come from Vault (**Settings**) or from `/opt/rhsa-manager/keys/key1` and `key2`. To patch, the SSH user needs sudo for the
commands in `deploy/sudoers-rhsa`. Being allowed to run `dnf` through sudo is effectively root, so treat the two private keys
as root credentials.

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

The database is an embedded H2 file in `data/db/` by default. Set `RHSA_DB_URL` to a PostgreSQL URL to use PostgreSQL instead.
