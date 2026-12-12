# MISP on soc-tools

**What it is:** [MISP](https://www.misp-project.org) (originally the *Malware Information Sharing Platform*) is an open-source threat-intelligence platform. It stores indicators of compromise (IPs, domains, file hashes) grouped in events, imports free OSINT feeds, and shares them with other tools through its API. **In this lab:** it holds the OSINT feeds and the lab's test indicator (Kali's address, event 438); a daily job on Wazuh-SOC exports its IP indicators to a Wazuh list, and Shuffle looks indicators up in it during enrichment.

| | |
|---|---|
| Version | **MISP 2.5.52**, pinned, via the official [misp-docker](https://github.com/MISP/misp-docker) at commit `88e90bf` (image versions in [versions.txt](versions.txt)) |
| Address | **https://192.168.56.20:8443** only (lab network). Self-signed certificate with `IP:192.168.56.20` in its SAN |
| Containers | `redis` (Valkey 7.2), `db` (MariaDB 10.11), `misp-core`, `misp-nginx`. `misp-modules` and `mail` are not run |
| Folder on soc-tools | `/opt/misp-docker` (`.env` mode 600, certificate and key in `ssl/`) |
| RAM (2026-11-27) | misp-core 241 MB, db 358 MB, redis 132 MB, nginx 9 MB |
| Start-up | The containers start with soc-tools. misp-core is healthy 5–7 minutes after boot. The very first start took about 23 minutes under Hyper-V |

Why MISP is here and how it feeds Wazuh: [docs/m2-threat-intel.md](../../docs/m2-threat-intel.md).

## Files here

- **`docker-compose.override.yml`**: the lab's changes to the official compose file. Compose merges it automatically.
  - misp-core doesn't wait for misp-modules (`depends_on: !override`, only redis and db).
  - The worker counts are passed in (`NUM_WORKERS_*`). `entrypoint.sh` reads them, but the official compose file doesn't pass them.
  - A 30-minute health-check grace period for the slow first start.
  - nginx is published as `192.168.56.20:8443` only (`ports: !override`).
  - `misp-modules` and `mail` are moved to the `optional` profile.
- **`misp.example.env`**: the `.env` with every secret left empty. Copy it to `/opt/misp-docker/.env` (mode 600) and fill the empty values with random 32-character strings. Values kept: `CORE_RUNNING_TAG=v2.5.52`, `BASE_URL`, admin email and org, `DISABLE_PRINTING_PLAINTEXT_CREDENTIALS=true`, `INNODB_BUFFER_POOL_SIZE=256M`, `PHP_MEMORY_LIMIT=1024M`, 1 worker per queue.
- **`versions.txt`**: the misp-docker commit and the four images that ran.

## Install, in short

1. Docker Engine and the Compose plugin on soc-tools (`/etc/docker/daemon.json`: [tools-vm/docker](../docker/daemon.json), container logs limited to 3 × 10 MB).
2. `git clone https://github.com/MISP/misp-docker /opt/misp-docker`, then check out `88e90bf`.
3. `.env` from `misp.example.env`, and `docker-compose.override.yml` from here.
4. The TLS certificate, in `/opt/misp-docker/ssl/`:
   ```bash
   sudo openssl req -x509 -newkey rsa:3072 -sha256 -nodes -days 825 \
     -subj "/CN=192.168.56.20/O=MiniSOC lab" -addext "subjectAltName=IP:192.168.56.20" \
     -keyout key.pem -out cert.pem
   sudo chown root:101 key.pem && sudo chmod 640 key.pem     # nginx runs as uid/gid 101
   ```
   The lab's certificate is valid until 2029-02-28. Its SHA-256 fingerprint is `1F:A4:CE:57:AD:32:55:B8:57:2D:04:8E:62:71:A8:31:48:55:58:9B:66:4E:3F:1C:DF:39:08:4E:68:28:0C:35`.
5. `sudo docker compose pull -q && sudo docker compose up -d`.

## Settings changed inside MISP

Stored in `/opt/misp-docker/configs/config.php`. All survived a container restart (checked 2026-11-28).

| Setting | Value | Why |
|---|---|---|
| `Security.check_sec_fetch_site_header` | true | Mitigates CVE-2026-54359 (an insecure default; a CSRF defence) |
| `Plugin.Enrichment_services_enable`, `…Import…`, `…Export…`, `…Action…` | false | misp-modules isn't run. Enrichment happens in Shuffle (milestone 4) |
| `MISP.disable_emailing` | true (set with `--force`) | No mail server in the lab |

Command line, from `/opt/misp-docker`:

```bash
cake() { sudo docker compose exec -T -u www-data misp-core /var/www/MISP/app/Console/cake "$@" 2>&1 | grep -vE '^WARN|level=warning'; }
cake Admin getSetting "MISP.disable_emailing"
```

## Content

- **Feeds** (*Sync Actions → Feeds*), both fetched as events, *Your organisation only*:
  - **Feodo IP Blocklist** (abuse.ch, CSV). It writes into the fixed event 437 and is set to **auto-publish**, because MISP's plain-text export only includes published events.
  - **The Botvrij.eu Data** (MISP format, about 435 events).
  - Not used yet: CIRCL OSINT, blocklist.de, URLhaus, ThreatFox, Tor lists.
- **Test indicator:** event 438, `ip-dst 192.168.56.40` (Kali), IDS flag on, published.
- **Warning lists** (*Input Filters → List Warninglists*). Policy: an enabled list means "these values are never a reason to alert". Enabled: 225, 220, 213, 209, 169, 168, 167, 77, 47. Deliberately off:
  - RFC 1918, RFC 5735 and the EICAR list, because the lab's test indicators use them.
  - The cloud, VPN and scanner ranges, because attackers rent those addresses.
  - Lists 227 and 150, because misp-core grew to about 1 GB of RAM while building their cache.
- **Scheduled tasks** (created by misp-docker, daily at 00:00 UTC): fetch and cache feeds, update galaxies, taxonomies, warning lists, notice lists and object templates.

## The service account for Wazuh

`wazuh-export@minisoc.test`, role **Read Only**. Its API key is read-only, limited to *Allowed IPs* 192.168.56.105, expires 2027-06-01, and is labelled "Wazuh CDB export". It lives only in the password manager and in a root-only file on Wazuh. Checked: creating an event with it returns HTTP 403. **Renew it before it expires**: create a new key with the same limits, update the file on Wazuh, then delete the old key.

## Checking that MISP is up

```bash
cd /opt/misp-docker && sudo docker compose ps --format '{{.Service}}: {{.Status}}'
curl -s --cacert /opt/misp-docker/ssl/cert.pem -o /dev/null -w '%{http_code}\n' https://192.168.56.20:8443/users/login   # expect 200
```

## Known and accepted

- **Diagnostics accepted as normal (2026-11-27):**
  - "Outdated version" (2.5.53 exists).
  - No antivirus module for attachments.
  - Email signing and STARTTLS warnings (email is blocked).
  - PHP `session.sid_bits_per_character` = 4.
  - `memory_limit` 1024M shown as "Low" (deliberate).
  - `simdjson` and `cake-resque` not installed.
  - Two schema deltas (`cake_sessions.id`, `galaxies.distribution`) with no pending or failed migrations.
- **Known CVEs** (CCCS AV26-986, CVE-2026-94401, CVE-2026-103659) are fixed in 2.5.48 or earlier. No advisory was found for 2.5.50 or later when this was checked (2026-11-26).
- **To do:** upgrade to 2.5.53 (change `CORE_RUNNING_TAG`, then `docker compose pull -q && docker compose up -d`). Rotate the admin password before MISP is used for anything beyond the lab.
