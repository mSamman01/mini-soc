# Test alerts for the enrichment workflow (milestone 4, step 4.6e)

Eight saved alerts shaped like Wazuh alerts (as in `alerts.json` on the manager). Each one tests one path through the Shuffle enrichment workflow. They are **synthetic**: the IPs, file and signatures are lab test values, and every rule description starts with `[TEST]`.

- **Ids:** t1–t6 and t8 use Wazuh-style ids from 2023 (`1700000000.46x`), so they can never match a real lab alert. t7 reuses the id of the real IRIS alert 3 (`1796080885.1091155`, the live SSH test from milestone 3) to test the "comment on the IRIS alert" path.
- **Public lookups:** only t2 (`8.8.8.8`), t3 (EICAR's SHA-256) and t4 (`example.com`) cause VirusTotal or AbuseIPDB lookups, all benign values. Nothing contacts these hosts: the services are only asked what they know about them.
- **How to use:** paste a file's contents as the workflow's runtime argument and run it with ▶, or POST it to the workflow's webhook (step 4.6e-4).

## Enrichment rules the expected results follow

1. Private and reserved IPs (10/8, 172.16/12, 192.168/16, loopback, link-local and the like) are **never** sent to VirusTotal or AbuseIPDB. They are checked against MISP only. The agent's own IP is never treated as an indicator (it's the monitored host itself).
2. IOCs are read only from known alert fields (source and destination IPs, file hashes, DNS query names, HTTP host, TLS SNI), never from free text such as `full_log` or usernames.
3. Per alert, at most 1 public IP (source first), 1 hash (SHA-256 preferred) and 1 domain are looked up: at most 3 VirusTotal lookups and 1 AbuseIPDB check (VirusTotal's free tier allows 4 a minute). Anything beyond that is listed in the summary as not looked up.
4. MISP is local and has no rate limit, so it gets every IOC found (lab IPs, public IPs, all hash types of the file, domains).
5. Every alert that reaches the workflow gets one Discord message, even with nothing to enrich. An IRIS comment is added only when the IRIS alert exists.

## Files and expected results

| File | Path tested | IOCs the parser should find | Lookups | IRIS |
|---|---|---|---|---|
| `t1-misp-lab-ip.json` | MISP match on lab IPs (rule 100202, level 12, group `misp`) | MISP flag yes; lab IP 192.168.56.40 (.30 is the agent itself). `http.hostname` is an IP, not a domain | MISP only (live check if MISP runs) | not found (test id) |
| `t2-ssh-public-ip.json` | Public IP (SSH brute force, rule 5712, level 10) | public IP 8.8.8.8 | VirusTotal IP report, AbuseIPDB check, MISP | not found |
| `t3-fim-eicar-hash.json` | File hash (FIM file added, rule 554) | SHA-256 `275a021b…51fd0f` (EICAR); MISP also gets its SHA-1 and MD5 | VirusTotal file report, MISP | not found |
| `t4-dns-domain.json` | Domain (Suricata DNS alert, EVE DNS v3) | domain example.com; lab IP 192.168.56.105 (.30 is the agent) | VirusTotal domain report; MISP for the IP and the domain | not found |
| `t5-nothing-to-enrich.json` | Nothing to enrich (sudo, rule 5402) | none (the agent's IP is not an indicator) | none; Discord still says "nothing to enrich" | not found |
| `t6-hostile-text.json` | Hostile text in attacker-controlled fields (rule 5710) | lab IP 192.168.56.200 only; the decoys in `full_log` (a domain, a public IP, an MD5) are ignored | MISP only | not found. The username stays inert in Discord and IRIS, and `$exec.agent.name` must stay literal text: the parser's `input_dollar_signs` must be 2, as offline |
| `t7-iris-alert-3.json` | Comment on an existing IRIS alert (replay of alert 3, rule 5712) | lab IP 192.168.56.1 | MISP only | IRIS alert 3 found, comment added |
| `t8-allowlisted-laptop.json` | Response allowlist (milestone 5): SSH brute force on aegis-victim (agent 002) from the laptop, 192.168.56.1 | lab IP 192.168.56.1 | MISP only | not found (test id). Wazuh Lab `check_candidate` must answer `offer: false` with `192.168.56.1: on the allowlist` in `skipped`, so no approval is ever asked for |

The DNS layout in t4 follows Suricata's EVE DNS version 3 (`dns.queries[].rrname`); the parser also accepts the older version 2 names. Check it against a real Suricata 8 DNS alert in milestone 7.
