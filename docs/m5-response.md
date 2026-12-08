# Milestone 5: Response (Wazuh active response, approved by the analyst in Shuffle)

_Status: done on 2026-12-08 (UTC). The response command, the least-privilege account and the manual and live tests were done on 2026-12-07 (13:50–17:16 UTC); the approval step was built into the enrichment workflow and the final test passed on the night of 2026-12-07 to 12-08 (23:30–01:00 UTC; 02:30–04:00 Riyadh)._

**Goal:** contain an attacker without handing the keys to the automation. When Wazuh sees an attack on the lab's target, the SOAR workflow offers the analyst one block of the attacking IP. Nothing is blocked until the analyst approves it inside the workflow, the block lifts itself after 10 minutes, and it can never reach the laptop or the SOC's own machines.

## What was built

| Part | Where | Details |
|---|---|---|
| Response command `minisoc-block` | Wazuh-SOC `ossec.conf` | Wazuh's `firewall-drop` (an `iptables` DROP rule in INPUT and FORWARD) with a **600 s timeout**, bound to agent 002 (aegis-victim) only and to rule 100999, which never fires, so **only a Wazuh API request starts it**. [Excerpt](../wazuh/manager/ossec.conf-active-response.excerpt.txt) |
| API account `shuffle-responder` | Wazuh API (RBAC) | Role and policy 100: `active-response:command` on `agent:id:002`, nothing else. It can't read alerts, list agents or touch agents 001 and 003 (tested: 403, error 4000) |
| Active response off on the laptop and soc-tools | Agents 001 and 003 | `<active-response><disabled>yes</disabled>` on the endpoints themselves, so the API refuses them for every user, admin included (error 1750) |
| Lab app **Wazuh Lab** 1.0.0 | Shuffle | [`check_candidate`](../tools-vm/shuffle/apps/wazuh-lab/1.0.0/src/app.py) decides whether an alert deserves an offer and for which IP; `block_ip` calls the API as `shuffle-responder`. Agent 002 and the command are fixed in the code, the lab allowlist is enforced there too, and the Wazuh API certificate is pinned (valid until 2027-09-30). The password stays in Shuffle's encrypted *App auth* |
| Approval and block steps | Shuffle workflow `minisoc-enrich` | Seven nodes after the enrichment message, described below |
| Form-link fix | Shuffle frontend (`nginx.conf.tmpl`) | Redirects approval-form links without Shuffle's internal `backend_url` parameter, so the form loads ([template](../tools-vm/shuffle/nginx.conf.tmpl), finding 10 in the [Shuffle README](../tools-vm/shuffle/README.md#findings)) |
| Test alert t8 | Repo | [t8-allowlisted-laptop.json](../shuffle-workflows/test-alerts/t8-allowlisted-laptop.json): a brute force on the victim from the laptop's own IP, which must never be offered |
| Playbook | Repo | [playbooks/contain-attacking-ip.md](../playbooks/contain-attacking-ip.md): what the analyst does from the Discord notice to closing the alert |

## How a block happens

```
Wazuh alert (agent 002, level ≥ 10 or a MISP match)
   └─▶ minisoc-enrich: parse → lookups → summary → IRIS comment → notify (milestone 4)
          └─▶ check      Wazuh Lab check_candidate: agent 002 only; first allowed source IP, else destination IP;
          │              never the victim itself, the allowlist (.1 .20 .30 .105, 10.0.2.0/24), or non-lab addresses
          └─▶ dedup      only if offer = true. Shuffle Tools check_cache_contains on "<ip>|<10-minute slice of
          │              the alert's time>", append: one offer per attacker per 10 minutes, however many alerts
          └─▶ offer      only if found = false. Discord: "APPROVAL NEEDED | block <ip> … (no link here by design)"
          └─▶ approve    User Input: the run pauses (WAITING) until the analyst answers in Shuffle's form
                 ├─ Stop ──▶ the run ends; nothing below runs
                 └─ Continue
                        └─▶ block         Wazuh Lab block_ip → PUT /active-response?agents_list=002 as shuffle-responder
                               │             → the manager sends minisoc-block600 to agent 002 → firewall-drop adds the DROP
                               │             rules (Wazuh rule 651) → removes them after 600 s (rule 652)
                               ├─▶ block_iris    only if the IRIS alert exists: "Containment … approved by <user>, note …"
                               └─▶ block_notify  Discord: "RESPONSE | block <ip> : success …, lifts <time> | approved by <user>"
```

**Where the analyst answers.** Discord and IRIS say an approval is waiting but carry no link (decision "option A", 2026-12-07): the approval link contains the run's key, which works without a login. The analyst logs in to Shuffle (with MFA), opens the waiting run of `minisoc-enrich`, copies `frontend_no_answer` from the `approve` step's result, puts `https://192.168.56.20:3443` in front of it (Shuffle stores it as a relative link) and answers in the form, with a note. Shuffle 2.3.0 has no answer buttons in the run view, and `/forms/<workflow>` without the key is a "run this workflow" form, not the approval (checked 2026-12-07 23:45 UTC).

## Four locks so a response never reaches the laptop

1. **Wazuh Lab** has agent 002 and the command fixed in its code.
2. **RBAC:** `shuffle-responder` may start a response on `agent:id:002` only.
3. **The endpoints:** active response is disabled on the laptop (001) and soc-tools (003), so the API refuses them for every user.
4. **`ossec.conf`:** the response block names agent 002 only.

On top of that, `check_candidate` never offers the lab's own machines (the laptop .1, soc-tools .20, the victim .30, Wazuh .105, VirtualBox's NAT range). Wazuh's own `<white_list>` has the same entries, but it only protects responses that a rule starts, not API requests, so the app enforces the list itself. Test 3 below proves it with an attack from the laptop's address.

## Security decisions

- **A human decides, inside the workflow.** The block runs only after Continue in Shuffle's User Input form, which records who answered and their note (`click_info.user`, `click_info.note`), and those go into the IRIS comment. Stop ends the run without blocking.
- **One question per attacker, not per alert.** One small SSH brute force (10 attempts) produced 12 alerts at level 10 or more (rule 5712 plus Suricata records matching a MISP indicator). Without de-duplication the analyst would get 12 approval requests. The key is the IP plus the 10-minute slice of the *alert's* time, so replayed alerts fall in the same slice as live ones.
- **Fails closed.** If `check` or `dedup` fails, no offer is made: the first `dedup` attempt crashed (a Shuffle Tools bug, see below) and nothing after it ran.
- **Blocks expire.** 600 s, then `firewall-drop` removes the rule by itself (Wazuh rule 652). A wrong block heals without anyone touching the victim.
- **Least privilege for the automation's credential.** The only secret the response needs is `shuffle-responder`'s password, and that account can do one thing on one machine. **Accepted risk:** RBAC can't limit *which* active-response command it starts on agent 002 (a throwaway VM).
- **Accepted risk, one workflow:** the approval step sits inside `minisoc-enrich`, and Shuffle 2.3.0 handles credentials badly around it:
  - while a run **waits** for an answer, its record holds the decrypted credentials of every action (all six lab secrets), and Shuffle never expires a waiting run (one test run waited 85 minutes through 17 runs of Shuffle's own 5-minute cleanup job);
  - a run that **ends without an approved Continue** (no offer needed, a refused offer, or Stop) keeps them too, because Shuffle only blanks credentials when a run ends normally (Shuffle finding 12, found at this milestone's session end: 15 records). With one workflow, that is every alert that isn't offered a block.
  - Splitting the response into a second workflow, started only when a block is offered, would avoid both for ordinary alerts. It was considered twice and not chosen, to keep the build small.
  - **Controls:** Shuffle's database isn't published and its folder is 750; at the end of every session, waiting runs are aborted, `minisoc-record-finder --ids-only` lists the records that still hold the responder password and they are deleted, then the indices are merged and all six secrets are scanned. No soc-tools snapshot is taken unless every scan finds 0 places.
- **Keyed links stay inside Shuffle.** Any Shuffle link with `authorization=` acts as a bearer credential (`api_continue` and `api_abort` work without a login; `frontend_continue` clicks Continue as soon as it opens). None goes to Discord, IRIS, the repo or a screenshot.

## Tests

### 1. Building blocks (2026-12-07, 13:50–17:16 UTC)

- **Responder account:** `GET /agents` empty, a response on 001 or 003 refused (403, error 4000), on 002 accepted. The API log records every request with the user name.
- **Manual block and automatic undo:** a block of an unused lab address at 14:31:52, rule 651 at 14:31:53, removed at 14:41:51, rule 652 at 14:41:53.
- **Live attack from Kali** (14:51): 10 SSH attempts as a made-up user; rule 5712 about 2 s after the first attempt. Blocked through the API at 14:54:41: Kali's SSH connection and ping then timed out, and the victim's DROP rule counted the packets. Alerts about the attacker kept coming after the block, because Suricata reads packets before `iptables` drops them. The block lifted itself after 601 s.
- **Approval step explored** in a scratch workflow: the run pauses, the form records the approver and the note, and the run resumes within seconds.

### 2. The approval and block steps with test alerts (2026-12-08, 00:11–00:28 UTC, victim off)

| Test | Alert | Result |
|---|---|---|
| 1. Offer and approve | t1 (agent 002, the victim talking to Kali's IP, a MISP match) | `check` skipped the victim's own .30 and offered **192.168.56.40** (destination); `dedup` stored it; Discord *APPROVAL NEEDED*; approved in the form by `msamman`; `block` refused cleanly with "agent 002 is not connected" (victim off, as planned); `block_notify` sent |
| 2. De-duplication | t1 again | `dedup` **found: true**; no second offer |
| 3. Allowlist | t8 (brute force on the victim from the laptop, .1) | `check` **offer: false**, "no IP in this alert may be blocked", the laptop listed as allowlisted |
| 4. Stop | t1, after clearing the de-duplication key | Answered **Stop**: `block` never ran. Shuffle 2.3.0 records the run as FINISHED, not ABORTED, and the steps after the approval get no result at all |

### 3. Final test: yesterday's real attack replayed, approved once, blocked on the victim (2026-12-08 UTC)

Kali stayed off (no RAM for it; test 1 of 12-07 already proved that the block stops Kali's traffic). The 12 alerts of the 12-07 brute force, which IRIS and Shuffle had never received because soc-tools was off during the attack, were replayed with `minisoc-replay.py` (20 s apart). Running: Wazuh-SOC (4 GB), aegis-victim (1.5 GB) and soc-tools resized to 2.5 GB.

| Time (UTC) | What happened |
|---|---|
| about 00:45 | Replay started: 12 alerts in scope (10 × rule 100200, 1 × 100202, 1 × 5712), all missing in IRIS and Shuffle |
| 00:45:18–00:45:33 | First alert (`1796655062.1091998`, rule 100200): IRIS alert #7 created, enrichment comment (assessment HIGH: a MISP indicator), offer of 192.168.56.40 on Discord; the run waits at `approve`. The other 11 runs stop at `dedup` |
| 00:46 (analyst) | Approved in Shuffle's form with a note |
| 00:46:30 | Victim: `firewall-drop` `check_keys` → `continue` for 192.168.56.40, answering alert `1796655062.1091998` |
| 00:46:30.879 | Wazuh rule **651**, *Host Blocked by firewall-drop Active Response* |
| 00:46:47 | Victim: `-A INPUT -s 192.168.56.40/32 -j DROP` and the same in FORWARD |
| about 00:49 | Replay done: 12 of 12 sent without errors |
| 00:46:31.7 | IRIS alert #7: the containment comment, naming the approver (`msamman`) and the note; Discord *RESPONSE* (`block_notify`). Run `c893955c…`: `block` success true, lifts 00:56:30Z |
| 00:56:31 | Victim: `firewall-drop` `delete` for 192.168.56.40 (same alert id), by itself after 600 s |
| 00:56:32.092 | Wazuh rule **652**, *Host Unblocked by firewall-drop Active Response*: **601.2 s after the block**. At 01:00:25 no DROP rule for .40 is left in INPUT or FORWARD |
| 00:57–00:59 | The 12 replayed alerts (#7–#18) and the old test alerts #3 and #4 closed in IRIS in one batch: **True Positive without impact** |

## Findings along the way

- **The approval form's link is unusable as Shuffle builds it** (Shuffle finding 10): it is relative, and it carries `backend_url=http://shuffle-backend:5001`, an internal Docker address that the browser blocks as mixed content, so the form hangs on *Loading Details…*. Fixed with a 302 redirect in the frontend's nginx that drops the parameter (`absolute_redirect off`, so the browser keeps port 3443).
- **A waiting approval holds the run's credentials** (Shuffle finding 8): Shuffle fills the decrypted credentials into every action of the run when it starts and blanks them only when the run ends. A forgotten test run kept the responder password in Shuffle's database until it was aborted.
- **So does every run that ends without an approved Continue** (Shuffle finding 12): the session-end scan found all six secrets in 15 finished runs: the test runs that stopped at `check` or `dedup`, the Stop test, and the 11 replayed alerts that didn't need a second offer. The two approved runs were clean. The new read-only `minisoc-record-finder` lists the records (ids, statuses and JSON paths only), and the session-end routine now deletes them before the scans.
- **Every approval link is a bearer credential** (Shuffle finding 9).
- **Shuffle Tools' *check datastore contains* crashes in 2.3.0** (`check_cache_contains() got multiple values for argument 'category'`); the older *check cache contains* works.
- **Stop is recorded as FINISHED**, and the steps after the approval simply don't appear in the run. To count refused offers, look at the steps, not the run status.
- **Alerts continue after a block.** Suricata on the victim sees packets before `iptables` drops them, so the attacker keeps raising alerts while blocked. De-duplication keeps those from asking the analyst again within the same 10 minutes.
- **12 alerts, not 15.** The 12-07 notes counted 15 alerts at level 10+ for the brute force (13 × rule 100200). The replay found 12, and a count of the day's alert archive (each level-10+ line from 14:51:02–03 grouped by Wazuh id) confirmed **12 unique alerts, each stored once: 10 × 100200, 1 × 100202, 1 × 5712**. The earlier figure was a miscount in the notes.
- **VirtualBox timing stalls** (host side, see the [incidents](incidents/)): Wazuh-SOC logged two RCU stall warnings during the build (about 00:06 and 00:27 UTC) and carried on; tests during those minutes passed.

## Metrics

| Path | Time |
|---|---|
| First attack attempt → Wazuh alert (12-07, live) | about 2 s |
| Analyst's Continue → DROP rule on the victim (rule 651) → IRIS record | a few seconds (approved at 00:46, rule 651 at 00:46:30.9, IRIS comment at 00:46:31.7) |
| Block → automatic unblock (rule 651 → 652) | 601.2 s (601 s on 12-07) |
| Alerts per approval request | 12 → 1 |

## Screenshots

Cropped to the application's content; no approval link or other key is visible in any of them.

| File | Shows |
|---|---|
| [m5-1-wazuh-rbac-policy.png](screenshots/m5-1-wazuh-rbac-policy.png) | The RBAC policy: `active-response:command` on `agent:id:002` only |
| [m5-2-wazuh-rbac-user.png](screenshots/m5-2-wazuh-rbac-user.png) | The `shuffle-responder` user with only that role |
| [m5-3-kali-blocked.png](screenshots/m5-3-kali-blocked.png) | Kali's SSH and ping timing out after the block |
| [m5-4-victim-drop-counter.png](screenshots/m5-4-victim-drop-counter.png) | The victim's DROP rule counting Kali's packets |
| [m5-5-alerts-after-block.png](screenshots/m5-5-alerts-after-block.png) | Alerts about the attacker still arriving after the block |
| [m5-6-manual-block-api.png](screenshots/m5-6-manual-block-api.png) | The manual block through the API as `shuffle-responder` |
| [m5-7-shuffle-workflow-response-steps.png](screenshots/m5-7-shuffle-workflow-response-steps.png) | `minisoc-enrich` with the response steps after `Notify`: `Check` → `Dedup` → `Offer` → `Approve` (User Input) → `Block` → `Block iris` and `Block notify` |
| [m5-8-shuffle-run-block-approved.png](screenshots/m5-8-shuffle-run-block-approved.png) | The approved run of the final test: `block` succeeded (192.168.56.40, agent 002, lifts after 10 minutes), the IRIS comment and the Discord notice sent |
| [m5-9-iris-containment-comment.png](screenshots/m5-9-iris-containment-comment.png) | IRIS alert #7: Shuffle's enrichment comment (assessment HIGH), then the containment comment with the approver and their note, a second after the block |
| [m5-10-victim-drop-and-rule-651.png](screenshots/m5-10-victim-drop-and-rule-651.png) | On the victim, the DROP rules for 192.168.56.40 and `firewall-drop`'s log answering the replayed alert; on Wazuh, rule 651 *Host Blocked* |
| [m5-11-replay-12-alerts.png](screenshots/m5-11-replay-12-alerts.png) | `minisoc-replay.py`: the 12 alerts of the 12-07 brute force sent to IRIS and Shuffle |
| [m5-12-dedup-and-allowlist.png](screenshots/m5-12-dedup-and-allowlist.png) | Test 2, the same attacker in the same 10 minutes: `dedup` found it, no second question. Test 3, a brute force from the laptop's address: `check` refuses to offer a block |
| [m5-13-automatic-unblock.png](screenshots/m5-13-automatic-unblock.png) | Ten minutes later: `firewall-drop` deletes the rule on the victim by itself, and Wazuh logs rule 652 *Host Unblocked* 601 s after rule 651 |
| [m5-14-discord-final-test.png](screenshots/m5-14-discord-final-test.png) | Discord during the final test (times in Riyadh, 2026-12-08): every replayed alert gets its enrichment message, but only the first one gets *APPROVAL NEEDED*; *RESPONSE … success True … approved by msamman* follows the approval |
| [m5-15-discord-test-1.png](screenshots/m5-15-discord-test-1.png) | Test 1 with the victim off: the offer, then *RESPONSE … success False* (the block was refused because agent 002 wasn't connected) |

## Topics practised

Containment in incident response (block, verify, let it expire), SOAR playbooks with a human approval gate, least privilege and role-based access control for an automation's credentials, defence in depth (four independent locks), allowlisting the SOC's own infrastructure, de-duplicating alerts into one decision, and treating approval links and run records as credentials.

## Still open

- **Restrict the Wazuh API (port 55000) to the laptop and soc-tools**: Kali can reach it today.
- **Update Wazuh Lab's certificate pin** when the Wazuh API certificate renews (2027-09-30).
- **A second workflow for the response** (offer, approve and the block steps, started as a subflow only when a block is offered): ordinary alerts would then leave no secrets behind (Shuffle findings 8 and 12). Not chosen for now; the session-end cleanup covers it.
- **Wazuh Lab reports `lifts_at` even when the block failed** (test 1's Discord message says *success False … lifts 00:27:24Z*). Cosmetic, but misleading: return it empty on failure in the next version.
- Delete the de-duplication key's old entries now and then (*Admin → Datastore*, key `minisoc_block_offers`): it only grows.
