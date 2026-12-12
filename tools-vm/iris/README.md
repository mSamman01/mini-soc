# DFIR-IRIS on soc-tools

**What it is:** [DFIR-IRIS](https://dfir-iris.org) is an open-source collaborative incident-response platform. Incoming alerts are triaged and merged into cases; each case holds its indicators (IOCs), assets, evidence, notes, tasks and timeline until it is closed with a resolution. **In this lab:** the case-management system. A Wazuh integration script turns every alert of level 10 or more into an IRIS alert, Shuffle comments its enrichment verdict on it, and the analyst works the case here and closes it with an outcome.

| | |
|---|---|
| Version | **DFIR-IRIS v2.4.29**, the official [iris-web](https://github.com/dfir-iris/iris-web) at tag `v2.4.29` (commit `340ce040`). Images and digests in [versions.txt](versions.txt) |
| Address | **https://192.168.56.20:9443** only (lab network). Self-signed certificate with `IP:192.168.56.20` in its SAN |
| Containers | `app`, `worker` (same image as app), `db` (PostgreSQL), `rabbitmq`, `nginx`. About 830 MB of RAM together |
| Folder on soc-tools | `/opt/iris-web` (`.env` root, mode 600) |
| RAM plan | MISP's containers are stopped while IRIS runs (restart policy `unless-stopped`). Wazuh + soc-tools with IRIS running left 1.87 GB free on the laptop (2026-12-01) |

Why IRIS is here and how Wazuh feeds it: [docs/m3-case-management.md](../../docs/m3-case-management.md).

## Files here

- **`docker-compose.override.yml`**: publishes nginx on `192.168.56.20:9443` only (`ports: !override`). The base file publishes HTTPS on every interface, including the NAT adapter. Compose merges the override automatically.
- **`iris.example.env`**: the lab's `.env` with every password, secret, salt, key and token left empty. Copy it to `/opt/iris-web/.env` (root, mode 600) and fill these with `openssl rand -hex 32`, generated on the VM: `POSTGRES_PASSWORD`, `POSTGRES_ADMIN_PASSWORD`, `IRIS_SECRET_KEY`, `IRIS_SECURITY_PASSWORD_SALT`. Values changed from IRIS's `.env.model`: `SERVER_NAME=192.168.56.20`, `KEY_FILENAME=minisoc_key.pem`, `CERT_FILENAME=minisoc_cert.pem`, `INTERFACE_HTTPS_PORT=9443`, `IRIS_ADM_EMAIL=admin@minisoc.test`.
- **`versions.txt`**: the tag, the commit, and the image ID and digest of each container (recorded 2026-11-30).

## Install, in short

1. Docker Engine and the Compose plugin on soc-tools (`/etc/docker/daemon.json`: [tools-vm/docker](../docker/daemon.json)).
2. `sudo git clone https://github.com/dfir-iris/iris-web /opt/iris-web`, then `sudo git -C /opt/iris-web checkout v2.4.29`.
3. `.env` from `iris.example.env` (secrets filled in on the VM, never shown), and `docker-compose.override.yml` from here.
4. The TLS certificate, in `/opt/iris-web/certificates/web_certificates/`. An equivalent one:
   ```bash
   sudo openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 \
     -subj "/CN=192.168.56.20/O=MiniSOC lab" -addext "subjectAltName=IP:192.168.56.20" \
     -keyout minisoc_key.pem -out minisoc_cert.pem
   sudo chown root:33 minisoc_key.pem && sudo chmod 640 minisoc_key.pem   # IRIS's nginx runs as www-data (uid/gid 33)
   ```
   With the key as root:101 (the group MISP's nginx uses), IRIS's nginx went into a restart loop. The lab's certificate is valid until 2029-03-03. Its SHA-256 fingerprint is `09:A9:F7:47:96:45:7B:99:8F:E2:11:BE:32:6C:27:3E:09:35:26:AF:31:10:BD:DB:3C:39:C1:CD:AB:4B:44:10`.
5. `sudo docker compose pull -q && sudo docker compose up -d`.
6. **Right after the first start:** IRIS writes the bootstrap admin password into the app container's log. Log in once with it, change it, then delete that log by recreating the container: `sudo docker compose up -d --force-recreate --no-deps app`, then `sudo docker compose restart nginx`.

## Accounts and rights

| Account | Group and rights | Notes |
|---|---|---|
| `administrator` | Built-in admin | Password changed after the first login, kept in the password manager. Used only for administration |
| `msamman` | Analysts: standard_user, alerts_read, alerts_write, search_across_cases, customers_read, activities_read. Customer IrisInitialClient | The analyst account for day-to-day work |
| `wazuh-integration` | Only group 4 *Wazuh alert ingestion*: alerts_read, alerts_write. Customer IrisInitialClient | API-only service account for Wazuh. Its web login is refused, and it gets "Permission denied" outside alerts (tested 2026-11-30). Its API key lives only in a root:wazuh 640 file on Wazuh |

**Renewing an API key:** in IRIS, *My settings* (or the user's page for the service account) → renew the key, then update `/etc/minisoc/iris-api.key` on Wazuh with `sudoedit`. A key that appears in a screenshot or a chat is renewed straight away (done once for `msamman`, 2026-11-30).

## IRIS IDs the integration uses

Read from IRIS's API on 2026-11-30. They are not in a natural order (Medium is 1).

| What | IDs |
|---|---|
| Alert status | New = 2 |
| Severity | Medium = 1, Unspecified = 2, Informational = 3, Low = 4, High = 5, Critical = 6 |
| IOC type | ip-dst = 77, ip-src = 79 |
| Asset type | Linux – Server = 3, Windows – Computer = 9 |
| TLP | red 1, amber 2, green 3, clear 4, amber+strict 5 |
| Customer | IrisInitialClient = 1 |

## Checking that IRIS is up

```bash
cd /opt/iris-web && sudo docker compose ps --format '{{.Service}}: {{.Status}}'        # 5 services up, nginx healthy
curl -s --cacert /etc/minisoc/iris-cert.pem -o /dev/null -w '%{http_code}\n' https://192.168.56.20:9443/login   # from Wazuh: expect 200
```

## Day to day in IRIS

- **Alerts** (left menu): the queue Wazuh fills. Assign, set the status, write a note, then close with a resolution or escalate with *Merge* (into a new or an existing case). The `misp` tag filter shows the alerts that involve known-bad indicators.
- **Case** tabs: Summary, Notes, Assets (with compromise status), IOC (with TLP), Timeline, Graph, Tasks, Evidence (files registered with their hashes).
- **Manage cases**: close cases when they're done. Don't delete them: closed cases keep their records and audit trail, and IRIS uses case #1 as its default.

## Known and accepted

- **Stored-XSS advisories** for IRIS (CVE-2026-16969, CVE-2026-18360, CVE-2026-18361): 2.4.26 is affected; the integration sends only validated values, and the advisories are re-checked before each upgrade.
- **No login rate limiting** (CVE-2026-16971 and CVE-2026-18362 have no fix yet). IRIS is reachable from the lab network only. To do: a rate limit in nginx.
- **The HSTS header has a typo** (`max-age=31536000: includeSubDomains`), and IRIS's public development root CA is mounted but not used in v2.4.29.
- **`rabbitmq:3-management-alpine` is a floating tag.** Its digest is recorded in [versions.txt](versions.txt); pinning it in the override is on the to-do list.
- **Display quirks:** the alert page shows IOC TLP as "-" (it is stored), and assets sent without a domain show as `None\<name>`.
