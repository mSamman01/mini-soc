# Velociraptor on soc-tools

**What it is:** [Velociraptor](https://docs.velociraptor.app) is an open-source endpoint visibility and digital-forensics (DFIR) tool. The server sends queries written in VQL (the Velociraptor Query Language), packaged as *artifacts*, to clients on the endpoints; the clients collect processes, network connections, logs and files and send them back as evidence, and notebooks analyse the results. **In this lab:** the server runs on soc-tools and a client on the victim; the analyst collects each case's evidence from here.

| | |
|---|---|
| Version | **Velociraptor 0.77.4** (GitHub release of 2026-11-23, commit `f48c1eb21`, build time 2026-11-23T00:40:03Z, go1.27.2). It fixes the advisories published on 2026-11-27 (CVE-2026-132797, -130319, -129973, -129966, -129965, -129964, -123449), which affect every version before 0.77.4 |
| Build | `velociraptor-v0.77.4-linux-amd64-musl` (static) for **both server and client**. The plain `linux-amd64` build targets Ubuntu 26.04 and later; soc-tools runs 24.04. The `sumo-musl` build only adds the AWS SDK |
| Server | Native `.deb` on soc-tools: service `velociraptor_server`, user `velociraptor` (UID/GID 111, no login), binary `/usr/local/bin/velociraptor`, config `/etc/velociraptor/server.config.yaml` (600), datastore and logs `/opt/velociraptor` (750) |
| Ports | **Frontend (clients) `192.168.56.20:8000`**, **GUI `192.168.56.20:8889`** (only the laptop, `192.168.56.1`, is allowed), API `127.0.0.1:8001`, monitoring `127.0.0.1:8003` |
| Client | aegis-victim: service `velociraptor_client` (root), `/usr/local/bin/velociraptor_client`, `/etc/velociraptor/client.config.yaml` (600), own key in `/etc/velociraptor.writeback.yaml` (600). Client ID **`C.e750dce14db00dc4`** |
| Login | Basic authentication over TLS, one administrator `msamman` (password in the user's lab secrets file) |
| RAM | Server process about 120 MB plus a 72 MB helper process; client about 94 MB. Laptop with Wazuh-SOC + soc-tools (2560 MB, Shuffle stopped) + aegis-victim: 0.61 GB free (2026-12-08) |

Why it's here: milestone 6 (investigation) in [docs/00-plan.md](../../docs/00-plan.md). Install log: [docs/status.md](../../docs/status.md) steps 6.0–6.26 and the [changelog](../../docs/changelog.md).

## Files here

- **`pem-map.py`**: read-only check. For each Velociraptor config file given, lists every field that holds a PEM block (certificate, public or private key) and gives each block a 16-hex ID made from its **public** key, so fields that share a key pair get the same ID. It never prints a key. Used to find out which private key a client config carries (see finding 5).
- **`artifacts/Custom.MiniSOC.AccountAudit.yaml`**: custom client artifact (added in the GUI under *View Artifacts → Add an Artifact*, 2026-12-09). Sources: `ShadowState` (each account's password state from `/etc/shadow`: locked, password set, empty, last change, expiry; **the hash itself is never returned**), `SudoersFiles`, `SudoersRules` (active lines of `/etc/sudoers` and `/etc/sudoers.d/*`), `LdPreload`.

No config file is kept here: the server config holds the CA private key and the client config holds the enrollment nonce and the shared mTLS key. `*.config.yaml` is gitignored.

## Install, in short (2026-12-08)

1. **Download and verify** on soc-tools (`~/velociraptor-0.77.4`, mode 700):
   ```bash
   V=velociraptor-v0.77.4-linux-amd64-musl; U=https://github.com/Velocidex/velociraptor/releases/download/v0.77.4
   curl -fsSL --proto '=https' -o $V.gz $U/$V.gz && curl -fsSL --proto '=https' -o $V.sig $U/$V.sig
   gunzip -k $V.gz
   gpg --keyserver hkps://keyserver.ubuntu.com --recv-keys 0572F28B4EF19A043F4CBBE0B22A7FB19CB6CFA1
   gpg --verify $V.sig $V        # signs the UNPACKED binary
   sha256sum $V.gz $V            # .gz = GitHub digest dc093453…5b10, binary = downloads page value 3d467bf0…0f9c
   ```
2. **Server config:** `(umask 077 && ./$V config generate -i)`: Self Signed SSL, linux, default datastore and logs (`/opt/velociraptor`), public DNS name `192.168.56.20`, DNS none, websocket comms no, one admin. Then three edits (backup `.orig` first):
   - `GUI.bind_address` `127.0.0.1` → `192.168.56.20`
   - new `GUI.allowed_cidr: [192.168.56.1/32]`
   - `Frontend.bind_address` `0.0.0.0` → `192.168.56.20`
3. **Server package:** `./$V debian server --config server.config.yaml --output deb/` (in 0.77.4 `--output` is a **folder**), review it with `dpkg-deb --info` / `--contents`, then `sudo dpkg -i deb/velociraptor-server-0.77.4.amd64.deb`.
4. **Client config and package:** `sudo -u velociraptor /usr/local/bin/velociraptor --config /etc/velociraptor/server.config.yaml config client --org root > client.config.yaml`, then `./$V debian client --config client.config.yaml --output deb/` → `velociraptor_client_0.77.4_amd64.deb`.
5. **Client install:** `scp -p` to the victim's home folder, check the package SHA-256 (`6932c5c3…3631f` for this build), `sudo dpkg -i`, delete the copy.
6. **Hardening after install:** `sudo chmod 750 /opt/velociraptor` (undo: `chmod 755`).

## Checks that passed

- Installed binaries (server and client) have the SHA-256 of the signed binary (`3d467bf0…f12f0f9c`).
- Server certificate `CN=VelociraptorServer`, issuer `O=Velociraptor CA`, SAN `DNS:VelociraptorServer`, valid 2026-12-08 → 2027-12-08, SHA-256 `EC:50:58:D3:…:05:8B:D4:6A`: the same on ports 8000 and 8889 and in Chrome on the laptop.
- **GUI allowlist, tested from a blocked address** (soc-tools itself): `401`, no `WWW-Authenticate` header, body `rejected`; from the laptop: `401 Unauthorized` with `Basic realm="Restricted"`, and `200` with the right password. So the allowlist answers **before** the password check.
- The client enrolled 3 s after its service started and keeps a TLS connection to `192.168.56.20:8000`.
- Wazuh saw both installs: on soc-tools rules 2901/2904/2902 (dpkg), 5901/5902/5904 (new group, new user, user changed); on the victim 2901/2904/2902.

## Findings

1. **The downloads page lists the SHA-256 of the unpacked binary next to the `.gz` file name.** The `.gz` matches GitHub's own asset digest instead. The GPG signature covers the unpacked binary. A failed hash check is explained only once you know which file each published value belongs to.
2. **`debian server --output` is a folder in 0.77.4**, not a file name (the docs still show `--output <file>`). The first build failed with "no such file or directory" and created nothing.
3. **The config is world-readable for a moment during install.** The package ships `/etc/velociraptor/server.config.yaml` as 644 and `postinst` runs `chmod -R go-r` afterwards; between the two, any local account could read the CA key. Low risk on soc-tools (few local accounts).
4. **No conffiles:** installing a newer package overwrites the config, and removing the package deletes it. Keep the backup in `~/velociraptor-0.77.4` (700).
5. **The client config carries a private key by design:** `Client.Crypto.client_certificate_private_key`, the optional **shared** mTLS client certificate, the same in every client built from this config. `pem-map.py` showed it is neither the CA key nor the server's TLS key, so a leaked client package can't impersonate the server; it could enroll a rogue client (the nonce already allows that). Option: `Frontend.require_client_certificates: true` would make the frontend refuse TLS from anything without it.
6. **Refused GUI requests are not logged.** Requests from outside `GUI.allowed_cidr` get `rejected` but leave no line in the GUI info or error logs. To see probes, log them elsewhere (a logging firewall rule on soc-tools).
7. **A helper process:** the server (`MainPID`) starts a child with the same binary and command line, as the same user, with no network socket (a Unix socket to its parent, the log files open) and a randomly named environment variable. Benign; its exact role isn't documented in what was found.
8. **Tools from GitHub:** built-in artifacts register third-party tools by GitHub URL (for example SwiftOnSecurity's Sysmon config, FireEye's Sunburst YARA rules, *serve locally*). The server may fetch them over NAT when an artifact needs them; an air-gapped SOC would pre-load them.
9. **A permission test raised a level-12 alert:** `sudo -u nobody ls /opt/velociraptor` (checking that other accounts can't read the datastore) opened a session for `nobody`, which Wazuh rule 40101 ("System user successfully logged to the system") rates 12: IRIS alert #19, closed as *Legitimate*. The earlier `sudo -u velociraptor … config client` raised only level-3 sudo/PAM alerts: 40101 covers default system accounts such as `nobody`, not custom service accounts like `velociraptor`, a gap a local Wazuh rule could close. (At first this alert was wrongly put down to `sudo -u velociraptor`; the raw log in IRIS settled it.)
10. **`Linux.Search.FileFinder` read nothing with `LocalFilesystemOnly=Y`** (the default) on the victim: 0 rows in 37 ms, `RowsScanned` 25. It only descends into block devices whose major number is in its built-in `LocalDeviceMajor` list, and the victim's LVM root apparently isn't in it. With `LocalFilesystemOnly=N` and a bounded glob: 1,814 rows in 0.82 s (2026-12-09). **Hit again on 2026-12-11** (milestone 7 scenario 3): two collections found nothing in `/home/*/Downloads/**`; the victim's root is LVM on device-mapper, **major 252** on this kernel; with `LocalFilesystemOnly=N` the same glob found the file at once. Option: a custom copy of the artifact with the default set to N.
11. **`Linux.Sys.Crontab` uploads the cron files by default** (15 files on the victim, all stock).
12. **`Linux.Ssh.AuthorizedKeys` has no `User` column in 0.77.4** (the documentation lists one): selecting it gives "Symbol User not found". The owner is in `OSPath`.
13. **Collections can wait minutes when the host is short of RAM.** Two collections stayed *Scheduled* for 5–6 minutes on 2026-12-09; the victim's console showed a kernel soft lockup (`CPU#0 stuck for 84s`, the idle task) with the laptop at 0.49 GB free. The client reconnected on its own and ran them.
14. **A collection waited 14 min 45 s in *Scheduled*, then ran in 1 s** (2026-12-12, milestone 7 scenario 5, `F.DCE99PONK1VFA`). The client showed "38 seconds ago" (polling) instead of *Connected*; the collection started the second it showed *Connected* again. The victim's kernel had logged `soft lockup - CPU#1 stuck for 1110s` and `910s` with the client's threads (`velociraptor_cl`) current: the hypervisor wasn't running that virtual CPU (VirtualBox on Hyper-V). Not RAM this time (the laptop had 2.6 GB free). Read the console and the VM's `VBox.log` before suspecting Velociraptor.
15. **`Linux.Sys.Crontab` misparses user crontabs.** It reads `/var/spool/cron/crontabs/<user>` as if it had a system crontab's user column, so for `* * * * * curl -s …` it shows *User* `curl` and the command without `curl`; the owner is the file's name. It also lists the file twice (its default globs `/var/spool/cron/**` and `/var/spool/cron/crontabs/**` overlap). The uploaded raw file is right.
16. **`Linux.Syslog.SSHLogin` returned no rows on Ubuntu 24.04**, which writes RFC 3339 times in `auth.log` (`2026-12-11T23:47:12.561041+00:00 aegis-victim sshd[2324]: Accepted password …`); the artifact apparently expects the classic `Dec 11 23:47:12` prefix. Upload `auth.log` with FileFinder instead.
17. **The client's CPU use:** 56 min 14 s of CPU in 1 h 26 min of the victim's uptime on 2026-12-11/12 (about 65 % of a core, soc-tools off for the first 17 minutes), consistent with scenarios 2 and 3.

## Notes for analysts

- `clients()` returns `first_seen_at` in **seconds** but `last_seen_at` in **microseconds**: convert with `timestamp()` before comparing.
- `Linux.Sys.BashShell` (the *Shell* tab) runs any command as root on the endpoint and needs the `EXECVE` permission (administrators only).
- Artifacts for the milestone 6 investigation: `Linux.Sys.Pslist`, `Linux.Network.NetstatEnriched`, `Linux.Sys.Crontab`, `Linux.Sys.Services`, `Linux.Sysinternals.Autoruns`, `Linux.Ssh.AuthorizedKeys`, `Linux.Search.FileFinder`, `Linux.Sys.BashHistory`, `Linux.Syslog.SSHLogin`; containment: `Linux.Remediation.Quarantine`.
- Read a collection's *Review* page (the request as JSON) before launching it, and check `RowsScanned` and the duration before trusting an empty result.
- In a notebook, `memoize(query=…, key=…)` plus `get(item=…, field=…)` joins two sources (used to put `/etc/passwd` and the shadow state side by side), and `chain(a={…}, b={…})` stacks two tables with the same columns.
