# Handover guide

For the team that runs RHSA Manager. It needs no internet, no Qualys API access, no change to how the VMs are built, and nothing
installed on them. It only needs SSH.

## What it does every week

1. You drop the weekly Excel file (one file, or `HO`, `HA` and `VH` together) on the page, or put it in the inbox folder.
2. Servers with letters in their name have no SSH key: they go to **Manual checks**. The app logs in to all others over SSH, asks `dnf`/`yum` which updates are available, and reads the installed packages and applications.
3. It decides for each vulnerability whether it is present or fixed, and stores the proof on its own disk, not on the VM.
4. It matches the new file with all earlier ones and with what the servers say. Whatever does not fit appears under **Doesn't look right**.
5. It patches Red Hat packages in the maintenance windows you set, or when you press **Patch**. Applications are never patched automatically.
6. You download the report with proof and send it back.

The VMs are rebuilt every week, so a fix can disappear again. The app notices a new build, marks what **came back**, and patches it
again in the next window. The history survives because it is kept on the app's own server.

## The weekly routine

| When | Do this |
|---|---|
| The Excel file arrives | Drop it on **Weekly files**, all three at once if it comes as HO, HA and VH. Checking all servers starts by itself |
| After the check | **Dashboard**: this week against last week. **Doesn't look right**: work from the top down. **Manual checks**: servers without an SSH key, and what the app could not do by itself |
| After patching | **Weekly files**, open the file, **Report with proof (ZIP)** |
| Every few weeks | Load new Red Hat data (**Settings, Red Hat data**), if you use it |

## The pages

| Page | What it shows |
|---|---|
| **Live fleet** | Every VM in 3D, grouped by trigram and environment, and which ones the app is connected to right now. Click a VM for its state. Drag to slide, scroll to zoom, Shift and drag to turn; the arrow keys, ‹ › or a click on its name go to a trigram |
| **Dashboard** | Totals, the new file against the last one, every weekly file as it stands today, open vulnerabilities per trigram and environment, updates dnf offers |
| **Doesn't look right** | Results where the server, dnf and the weekly file disagree (below) |
| **Weekly files** | Each file with its own result, comparison and reports |
| **Servers**, one server | Week-by-week history, everything that happened, available updates, applications, SSH attempts |
| **Manual checks** | Servers a person has to log in to, rejected keys, failed patches |
| **Settings** | Only for administrators. Vault, sign-in with WSO2, which servers have SSH access, trigram rules, column names, Red Hat data and fix rules, audit log |

### Doesn't look right

| Alert | Meaning | What to do |
|---|---|---|
| Fixed, but Qualys saw it again afterwards | The server showed the fix, and *Last Detected* in the new file is later than that | Open it: the evidence names the installed version. Look for an old kernel or a second copy, else send the proof to the Qualys team |
| Was fixed and came back | It had the fix and lost it, for example in a rebuild | Patch again |
| Gone from the file, but not fixed | The new file no longer lists it, the server still has the old version | Patch it anyway. Ask why Qualys stopped seeing it |
| Updated, but the old version still runs | The update is installed, the reboot is missing | Reboot |
| Qualys closed it and opened it again | The file has a *Last Fixed* and a later *Last Reopened* date | Look for what reinstalls the old version |
| dnf and the installed packages disagree | The versions look fixed, dnf still offers the update | Look at the package list on the server page |
| Vulnerable, but the repository has no update | The internal repository does not have the fixed version | Sync Satellite or the mirror |
| Server missing from the new file | It had open vulnerabilities and is not in the file at all | Was the VM removed? Is its Qualys agent running? |
| Qualys has not scanned this server lately | Its newest *Last Detected* is old | Check the Qualys agent |
| Fixed, waiting for the next Qualys scan | *Last Detected* is from before the fix | Nothing. It should be gone in the next file |

Mark an alert as known, with a note, when there is nothing to do. It opens again only if it was solved in between and returns.

## How it knows something is fixed

Several independent sources are compared; the evidence of each vulnerability shows them.

| Source | Used for |
|---|---|
| dnf / yum on the server | `updateinfo` says which RHSA the server still needs or already has; `check-update` lists every available update, the kernel included |
| Installed RPM versions | Compared with the *Required Version* in the *Results* column of the Excel file |
| Red Hat data (optional) | Compared with the fixed version Red Hat publishes. Independent of the internal repository |
| The running kernel | Installed but not running = waiting for a reboot |
| Application folders | Apache, Tomcat, WSO2, Spring Boot and Java libraries, also inside jars, compared with a fix rule |

When the facts are not enough the status is **Needs review**, never Fixed.

**A repository that is not synced offers nothing, and "dnf offers nothing" is therefore never counted as proof of a fix.**

### Red Hat data (optional)

On a machine with internet, download and drop on **Settings, Red Hat data**:

- RHEL 7, 8, 9: `https://security.access.redhat.com/data/oval/v2/` → `RHEL9/rhel-9.oval.xml.bz2` (and 7, 8). About 1 to 2 MB each.
- RHEL 10: Red Hat does not publish OVAL v2 for it. Use the CSAF files (`.json`, or several in a `.zip`) from
  `https://security.access.redhat.com/data/csaf/v2/advisories/`.

nginx, nodejs, php, postgresql and others exist in several *module streams* on RHEL 8 and later. An advisory for `nginx:1.26` is compared only on
servers where that stream is enabled; on the others the evidence says that the advisory is for another stream. Files loaded with an
earlier version of the app do not carry the stream: load them once more after the update.

### Fix rules for applications

A rule says "QID 731000 is fixed when spring-webmvc is at least 5.3.41, 6.0.25 or 6.1.14". Take the versions from the vendor's
advisory, write it once, and it applies to every server and every week. Some well-known ones (Log4Shell, Spring4Shell ...) are built in,
and titles such as "Apache HTTP Server prior to 2.4.62" are understood without a rule.

## The weekly file

`.xlsx`, `.xls` or `.csv`. The columns are found by name, in any order; extra columns are ignored. Used: TRI, ENV, Appli, First Detected,
Last Detected, Last Fixed, Last Reopened, QID, Title, Severity, Status, Asset Id, Asset Name, Asset IPV4, Solution, Asset Tags, Results, PA, Ticket and a few more.
Servers are matched by IP address. The RHSA number is read from the title or the solution. If a column is renamed one day, add the new
name in **Settings, Excel columns**.

**Keep the Results, Last Detected and Asset IPV4 columns in the export.** Without Results there is no required version, and without Last
Detected the app cannot tell whether Qualys looked before or after the fix.

### HO, HA and VH files

The week can come as one file or as several, for example `HO_Vulns_112026.xlsx`, `HA_Vulns_112026.xlsx` and `VH_Vulns_112026.xlsx`. The same servers
may be in all of them. The letters in the file name tell the type; without them the *Type Vul* column is used, and a file with neither counts as a file with everything.

- Each file is compared only with the last file **of its own type**. A vulnerability missing from the new HA file says nothing about HO and VH.
- The files of one week are shown as one week, with one total and one report. A vulnerability that is in two files counts once.
- A type that has not arrived yet is shown as *not here yet*; what was known about it stays as it was.
- A vulnerability that moves from one type to another keeps its history. It does not count as gone and new.
- A new week starts when a type arrives again with newer detections, when the date in the file name changes, or after four days. The same file imported twice stays in its week.
- After an incomplete week the servers are checked 90 seconds after the last file (`rhsa.wait-for-files-seconds`), so three files cause one check.

Other types can be set with `rhsa.importing.file-kinds: [HO, HA, VH]`.

### Trigram and environment

Trigram and environment come from TRI and ENV. If they are empty, the Qualys tags and then the host name are used
(**Settings, Trigrams & environments**), and you can set them by hand on the page of a server.

## Servers without SSH access

A server whose name has letters, such as `pabclx001`, is never contacted. A name that only repeats the address, such as `ip-10-1-2-3`, does not count.
Change the rule, or list exceptions, under **Settings, SSH access**; a single server can be changed on its page, tab *Connection*.

These servers are under **Manual checks**, with everything the weekly file reports for them. A person logs in, fixes them, ticks what is done and writes a
short note. The report shows these as *fixed by hand*, with name, time and note as proof, because the app did not see it itself.

- Qualys detects it again **after** that: it opens again by itself and appears under *Doesn't look right*.
- Qualys scanned the server again and it is **no longer in the file** of its type: closed by itself, with the scan dates as proof.

## Install (no internet on the server)

Needs one RHEL 8 or 9 VM **that is not rebuilt weekly** (4 CPU, 8 GB memory, 50 GB disk is a starting point) and Java 21 from your
internal repository. It must reach every server on port 22, plus WSO2 and Vault if you use them.

Copy the release files to the VM, then inside that folder:

```bash
sudo dnf install java-21-openjdk-headless
sudo ./deploy/install.sh
sudo vi /etc/rhsa-manager/rhsa-manager.env
sudo systemctl enable --now rhsa-manager
```

The installer writes a random password for the local administrator to that file. Then open `http://<vm>:8080`. To update later: replace the jar, run
`install.sh` again, restart the service. Your settings and data stay.

### One jar, or nginx in front

`rhsa-manager.jar` holds the pages and the backend, and is all you need. For HTTPS, or if pages must be served by nginx, add nginx on the
same VM. It then serves the pages from `rhsa-manager-web.zip`, and the jar answers only to nginx:

```bash
sudo dnf install nginx unzip
sudo ./deploy/install-nginx.sh
```

Replace the temporary certificate it makes with one from your CA. Use the same version of the jar and the ZIP. **Use HTTPS before real use:** people type a password on this page.

### Sign-in with WSO2

The team signs in with WSO2 Identity Server (OpenID Connect). You create the users in WSO2; this app never sees or stores their passwords.

| Who | Can do |
|---|---|
| **Administrator** | Everything. Only administrators can **patch**, choose the patch group of a server, decide whether it is checked over SSH or by a person, and open **Settings**: Vault, WSO2, SSH rules, Excel columns, Red Hat data, fix rules, audit log |
| **Everybody else** | Import files, check servers, manual checks, reports. No patch buttons and no Settings, and the server refuses those requests too |

**1. In the WSO2 console** (7.x: `https://<wso2>/console`)

1. *Applications, New Application, Traditional Web Application*, protocol **OpenID Connect**.
2. *Authorized redirect URL*: copy it from this app, **Settings, Sign-in (WSO2)**. It looks like `https://rhsa.example.local/login/oauth2/code/wso2`.
3. *User Attributes*: tick **Username** and **Groups**, then *Update*. Without this WSO2 sends only an internal ID.
4. *Advanced*: tick *Skip login consent* and *Skip logout consent*, or everybody is asked to agree at the first sign-in.
5. *Protocol*: copy the **Client ID** and **Client Secret**.
6. *User Management, Users*: create the people. Optional: a group such as `rhsa-admins` for administrators and `patch-team` for those who may sign in.

In WSO2 5.x the same is in `https://<wso2>/carbon`: *Service Providers, Add*; *Inbound Authentication, OAuth/OpenID Connect* with grant type *Code* and the
redirect URL as callback; *Claim Configuration* with `http://wso2.org/claims/username` and `http://wso2.org/claims/groups`.

**2. In this app**, signed in with the local administrator from `rhsa-manager.env`: **Settings, Sign-in (WSO2)**

1. WSO2 address, client ID, client secret. If the WSO2 certificate comes from your own CA, paste the CA certificate under *More connection options*.
2. **Administrators, WSO2 user names**: write your own WSO2 user name. That makes you the administrator. A group works too.
3. *Who may sign in*: a group, or empty for every user WSO2 lets into this application.
4. **Test without saving**, switch it **On**, **Save**. No restart needed.
5. Sign out, **Sign in with WSO2**, and check that you see *Settings*.

The administrator list is read on every request: taking a name off works at once. A user disabled in WSO2 is out at the latest 10 hours after the
last sign-in; to end it at once, restart the app. Use only the user name to name people, not an attribute that users can change themselves in WSO2.

**The local administrator** (`RHSA_ADMIN_USER`, `RHSA_ADMIN_PASSWORD` in the env file) always works, also when WSO2 is down or set up
wrongly: *Use the local administrator account* on the sign-in page. Keep that password in your password safe and use it only for that.

The client secret is stored encrypted in `data/login.json`. `RHSA_WSO_ADDR`, `RHSA_WSO_CLIENT_ID`, `RHSA_WSO_CLIENT_SECRET` and `RHSA_WSO_ADMINS`
(names separated by commas) in the env file win over the page. Use HTTPS (nginx, above).

### SSH access

The app logs in as one user with two private keys: the second is tried when the first does not work. If neither works the server goes to
the **Manual checks**. Checking needs no special rights. Patching and rebooting need `sudo` without a password for the commands in
`deploy/sudoers-rhsa`; if your SSH user already has sudo rights there is nothing to add.

The keys come from Vault (below) or from `/opt/rhsa-manager/keys/key1` and `key2` (owner `rhsa`, mode 600).

### Vault

**Settings, Vault**: address, namespace, role ID and secret ID. The button **How to set up Vault** there lists every secret, variable name
and policy to create; [README.md](README.md#vault-setup) has the same guide. Then the paths of the secrets:

- **SSH keys**: one path and field per key, plus the user name if you keep it there. Read at the start and again after 10 minutes, kept in memory only.
- **Database login**: used at the next start of the app.

**Test without saving** shows each step: sign in, first key, second key, database. If a gateway in front of Vault asks for an
`Authorization: Bearer` header, put that token under *More connection options*. The secret ID is stored encrypted in
`data/vault.json`; its key is in a separate file in the same folder, so protect the folder. You can also set `RHSA_VAULT_*` in the env file.

A secret ID can expire. Vault then refuses the sign-in and the page says so. The app goes on with the keys it has in memory; after a
restart, runs stop with a clear message until you enter a new secret ID.

### Database

The built-in database needs no setup and is enough for a few thousand servers. For PostgreSQL set `RHSA_DB_URL` in the env file, or use the
database login from Vault. Moving to PostgreSQL starts with an empty database; the weekly files can be imported again, but the
earlier history and proof stay in the old one. Decide before you start.

### Rebuilt VMs show a new SSH host key

That is normal after a rebuild, but it could also be another machine, so it is refused until someone confirms. Choose one:

- set the hours in which VMs are rebuilt, for example `rhsa.ssh.rebuild-windows: ["SUN 01:00-06:00"]`. New keys are accepted in those hours, and logged;
- confirm per server: **Accept new host key**.

### Settings to review in /etc/rhsa-manager/application.yml

```yaml
rhsa:
  app-scan:
    roots: [/opt, /srv, /app, /data]   # where your applications live
  ssh:
    rebuild-windows: ["SUN 01:00-06:00"]
  patch:
    groups:                            # nothing is patched automatically until you set this
      - name: test
        hostname-pattern: ".*(dev|tst).*"
        auto-patch: true
        auto-reboot: true
        windows: ["MON-FRI 22:00-02:00"]
      - name: default
        auto-patch: false
```

### What Patch does on a VM

It installs security fixes and nothing else. There is no button that runs a plain `dnf upgrade`.

1. **Dry run first.** The app asks `dnf` what it would do (`--assumeno`). If that would remove, replace or downgrade a package, or change one listed in
   `never-touch`, **nothing is installed** and the server goes to **Manual checks**.
2. **Install.** `dnf upgrade-minimal --advisory=RHSA-...` for the reported RHSAs. If the repository has no advisory data, exactly the fixed version of each
   package, never "the newest". **All security fixes** runs `dnf upgrade-minimal --security`. RHEL 7 uses the same with `yum`. The installation goes on
   when the connection breaks, so it does not stop half way.
3. **Compare.** Services and listening ports must be the same as before. If something is lost, the app does not reboot, opens a manual check and
   **stops the whole run**. Automatic patching waits until a person closes that task.
4. **Check again** and save the output as proof. A fix the repository does not offer goes to **Manual checks**.
5. **Reboot** only if the VM needs it (`needs-restarting -r`) **and** its patch group has `auto-reboot: true`. Off by default: the finding then waits as
   **Needs reboot** and a person reboots the VM.

With several servers, the first one is patched alone. The others follow only when it came out well. **Dry run** does step 1 only and shows the result on the
server's page. Only administrators can patch. A fix can still change how an application behaves, so patch test servers first, then production, and take a
snapshot of important VMs before.

Packages your applications depend on can be protected in `application.yml`:

```yaml
rhsa:
  patch:
    never-touch: ["redhat-release*", "java-*", "httpd*", "postgresql*"]
```

Start with 5 to 10 test servers and compare the result with what you know about them. Then import the full file.

### Try it without servers

`java -jar rhsa-manager.jar --rhsa.demo=true --rhsa.data-dir=./demo-data` with `RHSA_ADMIN_PASSWORD` set starts a made-up fleet with three weeks of
history. It never connects to a real server and refuses to run on real data. Good for training.

## Proof

Each vulnerability keeps every check, patch and decision with time, server, VM build and the versions read. The report ZIP holds the
Excel file, a page to print, the proof log and checksums (`sha256sum -c SHA256SUMS.txt`). Records are chained by hash: a record edited or
removed later shows up as altered. This is not a digital signature: someone with full access to the database could rebuild the chain. Send
the ZIP out every week, so an outside copy exists.

**Back up `/opt/rhsa-manager/data`.** It holds the history and all proof. A copy of the built-in database is written to `data/backups` every
night (14 kept); copy that folder to another machine. To restore: stop the service, unzip a backup into `data/db`, start the service.

## The Qualys agent

The agent on the VM only collects data. The vulnerabilities are worked out on the Qualys platform, so there is no result list on the VM
to read, and the weekly file stays the source. The app shows for each server whether the agent runs, and **Start Qualys scan** makes it
scan now, so the next file shows your fixes. `rhsa.qualys.scan-after-patch: true` does that after every patch.

## Limits

- An old Java library is reported as fixed once the file is replaced. The application must be restarted to stop using it.
- The search reads versions from file names. A library copied into a jar without its version in the name ("shaded") is not found.
- Applications inside containers are not searched.
- Folders the SSH user cannot read are listed, and findings there stay in review. Give the user read access, or set `rhsa.app-scan.as-root: true`, which needs `/bin/sh` in sudoers (full root).
- An httpd installed from RPM is not judged by its version number, because Red Hat backports fixes. Its RHSA is what counts.
- WSO2: the update level is read from `updates/config.json` or `updates/product.txt`. **Check this on one of your WSO2 servers first.** If the level cannot be read, the finding stays in review.
- Everyone who can sign in can import files and start checks. Limit who may sign in with a WSO2 group. The audit log (**Settings**) names who did what.

## When something is wrong

| Problem | Look at |
|---|---|
| Nothing happens after dropping a file | **Jobs & reports**, then `journalctl -u rhsa-manager` |
| Many servers "No key works" | **Settings, Vault**, Test. Then the public key of the SSH user on one of those servers |
| "Vulnerable, but the repository has no update" | Sync Satellite or the internal mirror, then patch again |
| Many vulnerabilities "Needs review" | The file has no Results column, or an application has no fix rule |
| "This WSO2 account may not use this app" | The page names the account. If it is the wrong one (WSO2 remembers who is signed in in that browser), press **Use another WSO2 account**. Otherwise the user is in none of the groups under *Who may sign in*. The page **Settings, Sign-in** names the user and the groups WSO2 sent |
| A long ID instead of the user name, or no Settings for the administrator | WSO2 does not send the user name: tick *Username* in *User Attributes* of the application, sign in again |
| WSO2 shows "callback / redirect URI mismatch" | The redirect URL in WSO2 must be exactly the one on **Settings, Sign-in**, including http or https and the port |
| Nobody can sign in with WSO2 | *Use the local administrator account*, then **Settings, Sign-in**, Test |
| The 3D view stays empty | The browser has no WebGL (often in remote desktops). The flat map shows the same |

## Before the previous owner leaves

- [ ] The new administrator is on the list in **Settings, Sign-in**, and the leaver is not
- [ ] Change the local admin password in `rhsa-manager.env` and restart; it belongs in the team's password safe
- [ ] New SSH keys and a new Vault secret ID, owned by the team
- [ ] The team knows who exports the weekly file and who may patch
- [ ] The source code is in the team's own repository
- [ ] A backup was restored once as a test
