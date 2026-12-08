# Playbook: contain an attacking IP on aegis-victim

_Mini SOC, milestone 5. Tools: Discord, DFIR-IRIS, Shuffle (`minisoc-enrich`), Wazuh. Tested 2026-12-08: [docs/m5-response.md](../docs/m5-response.md)._

## When this playbook starts

Discord shows **`APPROVAL NEEDED | block <ip> on aegis-victim for 10 min | rule <rule> | Wazuh id <id>`**.

Shuffle sends it only when all of these hold:
- a Wazuh alert from **aegis-victim** (agent 002), level 10 or more or a MISP match;
- it names an IP that may be blocked: not the victim itself, not the lab's own machines (.1 laptop, .20 soc-tools, .105 Wazuh, VirtualBox NAT), not a private address outside the lab;
- no offer for that IP in the same 10 minutes of alert time. One offer covers a whole burst of alerts.

The block is **firewall-drop on the victim for 600 s**, then it lifts itself. Nothing happens until you answer.

## 1. Triage (IRIS), about 2 minutes

1. Open IRIS (`https://192.168.56.20:9443`) → **Alerts**, and find the alert with the Wazuh id from the Discord message (*Source reference*).
2. Read Shuffle's enrichment comment: assessment (high / medium / low / none), `complete`, and what MISP, VirusTotal and AbuseIPDB said. `complete: no` means a source didn't answer, so treat "none" as "unknown".
3. Look at the alert itself: the rule, the source and destination, the agent. Ask:
   - Is the IP really the attacker? For outgoing traffic from the victim (a reverse shell, a call to a malicious IP), the offer names the *destination*, the far side.
   - Is it expected, such as an authorized test or an admin? Then don't block: answer **Stop** (step 2) and close the alert as a benign true positive or a false positive.
   - Is it still happening? Check for more alerts from the same IP in IRIS or the Wazuh dashboard.

## 2. Decide (Shuffle)

1. Log in to Shuffle (`https://192.168.56.20:3443`, with MFA) → **Workflows** → **minisoc-enrich** → its runs. Find the run with status **WAITING**.
2. In that run, open the **`approve`** step's result → `links` → copy **`frontend_no_answer`** with its copy icon.
   - Copy **only** that one. `frontend_continue` approves as soon as it opens, and `api_continue` / `api_abort` act without a login.
   - **Never** paste any of these links into Discord, IRIS, a ticket or a screenshot: each one carries the run's key.
3. In a new tab, type `https://192.168.56.20:3443` and paste the link right after it (it's stored without the server address). The form opens with the question, *Add note*, **Continue** and **Stop**.
4. Write a note that a colleague will understand later, for example *"SSH brute force from .40, MISP match, block 10 min"*. Then click:
   - **Continue** to block for 10 minutes, or
   - **Stop** to leave it unblocked. The run ends and nothing is blocked.
5. Close the form tab (its address holds the key).

## 3. Verify (2 minutes after Continue)

- **Discord:** `RESPONSE | block <ip> : success True, … lifts <time> | approved by <you>`. If `success False`, the message gives the reason: for example *agent 002 is not connected* (the victim is off or its agent is down) or *refused by the Wazuh API*. Nothing was blocked, so fix the cause and decide again.
- **IRIS:** the alert has a second comment, *Containment (milestone 5): block of <ip> … approved by <you>, note: …*.
- **Wazuh:** rule **651** *Host Blocked by firewall-drop Active Response* for aegis-victim, within a few seconds of your click.
- **Optional, on the victim:** `sudo iptables -S INPUT | grep -- '-s <ip>'` shows the DROP rule.

**Expect alerts to continue** about the blocked IP. Suricata on the victim sees packets before `iptables` drops them. Within the same 10 minutes they won't ask you again.

## 4. Recover and close

- After **600 s** the block lifts itself: rule **652** *Host Unblocked*, and the DROP rule is gone. If the attacker comes back after that, a new offer arrives, and you decide again with the new evidence.
- In IRIS, set the alert's resolution:
  - **True Positive with impact**, if the attack got anywhere: escalate to a case and investigate (milestone 6, Velociraptor);
  - **True Positive without impact**, for a contained attempt;
  - **False Positive**, if the IP was not hostile. Then also tell whoever maintains the detection.
- Add a closing note: what you decided, why, and what you checked.

## If something goes wrong

| Symptom | Meaning | What to do |
|---|---|---|
| No *APPROVAL NEEDED*, but alerts about an attacker | An offer for that IP was already made in this 10-minute slice, the IP is allowlisted, or the alert isn't from agent 002 | Check `check` and `dedup` in the run. For a real emergency outside this playbook's scope, use Wazuh directly as an administrator |
| The form hangs on *Loading Details…* | The `backend_url` redirect isn't in place | Remove `&backend_url=…` from the address by hand; check `nginx.conf.tmpl` on soc-tools |
| Chrome says the site can't be reached (host `forms`) | The link was pasted without the server address | Put `https://192.168.56.20:3443` in front |
| `success False`, agent not connected | The victim or its agent is down | Start it, wait for the agent, decide again |
| A run is still WAITING at the end of the shift | Nobody answered | Answer it or abort it. A waiting run holds the workflow's decrypted credentials |
| End of the session | Runs that weren't approved (no offer needed, Stop) still hold the workflow's decrypted credentials (Shuffle finding 12) | Run the session-end routine in `docs/status.md`: `minisoc-record-finder --ids-only`, delete those run records, merge, and scan all six secrets before any soc-tools snapshot |

## Why it's built this way

- **A human approves every block**, inside the workflow, and the approver and note are recorded in IRIS.
- **The automation's account can do one thing:** start a response on aegis-victim (Wazuh RBAC). Four independent locks keep responses away from the laptop.
- **Blocks expire**, so a mistaken block heals itself in 10 minutes.
