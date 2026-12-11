# Playbook: malicious file downloaded on a lab host

_Mini SOC, milestone 7 scenario 3. Tools: Wazuh (real-time file monitoring, Suricata, the MISP indicator list), Shuffle (`minisoc-enrich`, VirusTotal), DFIR-IRIS, Velociraptor. Tested 2026-12-11: [docs/m7-scenarios.md](../docs/m7-scenarios.md#scenario-3-eicar-test-file-downloaded-from-a-misp-listed-host)._

## When this playbook starts

| Rule | Level | What it means |
|---|---|---|
| **100400** | 10 | **A new or changed file in a user's Downloads folder.** Real-time file monitoring; the alert carries the file's MD5, SHA-1 and SHA-256. Arrives within a second |
| 100202 | 12 | Suricata signature on traffic with a MISP-listed IP, for example `ET HUNTING curl User-Agent to Dotted Quad` (a script downloading from a bare IP) |
| 100201 | 10 | The host connected **to** a MISP-listed IP (`http` record, or a flow summary) |

100203 (`fileinfo`, level 5) and 100204 (flow summary, level 5) stay in Wazuh as context.

**The file alert alone says only that a file arrived.** The hash verdict (Shuffle's comment) and the network alerts at the same second say whether it matters.

## 1. Triage (IRIS, about 3 minutes)

1. **Alerts → Status: New.** Group the burst: one host, the same second or two.
2. Open the **100400** alert and read Shuffle's comment: **File SHA256** and the **VirusTotal** line (detections out of engines, label). A high count is a known-bad file; 0 detections or "not found" means unknown, not clean.
3. Answer three questions:
   - **Where did it come from?** The 100202/100201 alerts of the same second give the remote IP and port. A MISP match makes the source known-bad.
   - **Who and what downloaded it?** A `curl` or `wget` signature points to a script or a shell, not a browser.
   - **Did it run?** Nothing in the SIEM answers this: go to step 4.

## 2. Contain (Shuffle, about 1 minute)

For the victim's outgoing connection, the block offer names the **destination** (the victim's own address is allowlisted). Approve the first offer with a note (file name, hash prefix, VirusTotal count, MISP event) and follow [contain-attacking-ip.md](contain-attacking-ip.md), sections 2 and 3: rule 651, and 652 about 600 s later.

**Expect a second offer** from a late flow record (here: the download script's own guard ping, 5 minutes later). If the first block is active, answer **Stop**: "duplicate, late flow record".

## 3. Scope (Wazuh, about 2 minutes)

Wait about 5 minutes for the flow records, then hunt with the read-only script (routine in `docs/status.md`), anchored on the time and matching both the IP and the file name, because the file alert carries no IP:

```bash
sudo /var/ossec/framework/python/bin/python3 alert-archive-grep.py '^\{"timestamp":"<day>T<hour>:(<minutes>):.*(<source IP, dots escaped>|<file name>)' --since <day>
```

Compare with the sensor on the victim (`grep` the time and the IP in `/var/log/suricata/eve.json`, count by `event_type`): one `alert`, `http`, `fileinfo` and `flow` record per download.

## 4. Investigate the host (Velociraptor, about 10 minutes)

**Questions:** *is the file what the hash says, did it run, and is anything still talking to the source?* Follow [investigate-endpoint-velociraptor.md](investigate-endpoint-velociraptor.md):

1. **Volatile state first:** one collection with `Linux.Sys.Pslist` and `Linux.Network.NetstatEnriched`. In **that collection's** notebook (check the URL ends in its flow ID):

   ```sql
   SELECT Pid, Name, Exe, CommandLine FROM source(artifact="Linux.Sys.Pslist")
   WHERE Exe =~ "Downloads|<file name>" OR CommandLine =~ "Downloads|<file name>|<source IP>"

   SELECT Laddr, Lport, Raddr, Rport, Status, Pid FROM source(artifact="Linux.Network.NetstatEnriched")
   ```

   **`source: Not found` means the notebook belongs to a collection without that artifact: the empty table proves nothing.**
2. **Collect the file:** `Linux.Search.FileFinder` with `SearchFilesGlob` = `/home/*/Downloads/**`, **`LocalFilesystemOnly` = N** (with Y it reads nothing on the LVM victim), `Calculate_Hash` = Y, `Upload_File` = Y. The three hashes must match the ones in the Wazuh alert.
3. **Never download a live sample to the analyst's workstation** (here: the laptop's Defender would quarantine it and flood the laptop's agent). The evidence stays on the Velociraptor server.

## 5. Remove and verify (about 2 minutes)

Only after the file is collected. On the host, a guarded one-liner that deletes exactly the collected file:

```bash
[ "$(hostname)" = "<host>" ] && f=<path> && echo "<SHA-256>  $f" | sha256sum -c - && ls -l --time-style=full-iso "$f" && rm -v "$f" && date -u +"removed %T.%3N UTC"
```

Then confirm the SIEM recorded it: Wazuh rule **553** (`deleted`, level 7) for the same path, within a second.

## 6. Case and closure (IRIS, about 10 minutes)

1. **Merge the burst:** the 100400 alert into a new case, then the others into that **existing** case (IRIS 2.4.29 bug with several alerts into a new case).
2. **IOCs:** merging into an existing case imports none. Add the source IP (`ip-dst`, TLP:AMBER for lab indicators) and the file's SHA-256 (`sha256`; TLP:CLEAR for public test files).
3. **Evidence tab:** register the collected file (name, size, SHA-256, collection ID, where it is stored).
4. **Closing note:** question, answer, timeline, evidence, remediation, separate findings, verdict. Only state what a check actually showed.
5. Asset compromise status; classification **Malicious-Code** (Virus for the file, Malware-Distribution for the source host); severity **Medium** if the file never ran; status **True positive without impact**; **Close case**.

## Why it's built this way

- **Wazuh has no antivirus.** Real-time file monitoring on the folders where users drop files is the host-side tripwire, and the hash it records is what makes a reputation lookup possible. Default rules 554/550 (levels 5 and 7) stay below the IRIS scope; 100400 raises only the Downloads folders.
- **The network sensor names the source, not the file.** No ET Open signature matches a plain EICAR download; the MISP match and the `curl` signature tell where it came from, the hash tells what it is.
- **Contain the source, then preserve, then remove.** The block stops further downloads, the collection keeps the proof, the guarded removal deletes exactly what was collected.

## Lessons from the test run

- **An empty result is only evidence if the search ran.** FileFinder returned nothing twice (`LocalFilesystemOnly` default, a known milestone 6 trap, repeated because the playbook wasn't read first), and a notebook in the wrong collection printed `source: Not found` over two empty tables. Both looked like "nothing found".
- **Test the tripwire with a harmless file first.** A test file in Downloads raised 100400 in 12 ms before the real run, and showed that the Downloads entry wins over a broader `/home` entry with a filename restriction.

## Measured on 2026-12-11 (scenario 3)

| Metric | Value |
|---|---|
| Time to detect (host, 100400) | 71 ms after the download started |
| Time to detect (network, 100202/100201 in Wazuh) | 3.6 s (Suricata itself: 44 ms) |
| Hash verdict (Shuffle's comment after the IRIS alert) | 20 s |
| Time to respond (first replayed alert to approved block) | 2 min 15 s |
| Block duration | 601 s (600 s configured) |
| Phase gap (attack to replay, a RAM constraint of the lab) | about 16 min |
| Time to close (first IRIS alert to closed case) | about 30 min (about 10 of them lost to the FileFinder trap) |
| Alerts → level 10+ → approvals → cases | 6 → 4 → 1 (plus 1 declined duplicate) → 1 |
