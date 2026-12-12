# Wazuh dashboard: MiniSOC - SOC view (milestone 8)

One screen for the four lab scenarios of [milestone 7](../../docs/m7-scenarios.md): what happened, what was done about it, how fast, and how noisy the tools were.

![MiniSOC - SOC view](../../docs/screenshots/m8-1-soc-view-dashboard.png)

| File | What it is |
|---|---|
| [`minisoc-soc-view.ndjson`](minisoc-soc-view.ndjson) | Saved-objects export: the dashboard and its 4 panels (5 objects). sha256 `f01dc73b19acac0b6ee9a6f558fa718b8f372cf661fbdfebd53a4c010bdd3021` |

## Panels

| Panel | Type | Query | What it answers |
|---|---|---|---|
| **Lab high alerts over time by ATT&CK tactic** | Vertical bar, per hour, split by `rule.mitre.tactic` | `rule.level >= 10 and not agent.id:001 and not rule.id:521` | When each attack happened and how far along the ATT&CK chain it got. *Not mapped to ATT&CK* = detections without a technique tag (here: the threat-intel rules 100200–100205) |
| **Containment actions (active response)** | Saved search | `rule.id:(651 or 652) and agent.id:002` | Every firewall block and lift on the victim, to the millisecond, with the blocked IP (`data.srcip`). Block duration = 652 − 651 |
| **Incident metrics** | Markdown | – | Time to detect, respond and close per scenario. **Static**: Shuffle and IRIS times are not in the Wazuh index; the numbers come from [`metrics/`](../../metrics/README.md) |
| **High alerts by agent and rule** | Data table | `rule.level >= 10` (all agents, laptop included on purpose) | Where the alert volume comes from: the panel for tuning. Count, share, highest level and the latest description per rule |

Lab scope: agent 001 is the laptop (outside the IRIS scope), 002 aegis-victim (with Suricata), 003 soc-tools, 000 the manager. Rule 521 on soc-tools is the rootcheck false positive of scenario 1, fixed at its source on 2026-12-10; it is left out of the timeline and left in the volume table.

The dashboard stores its time window (**2026-12-10 13:00 → 2026-12-12 02:00 UTC**, 16:00 → 05:00 Riyadh), so it always opens on the scenarios.

## Import

1. Wazuh dashboard → ☰ → **Dashboards Management → Saved objects → Import**.
2. Pick `minisoc-soc-view.ndjson`; keep *Check for existing objects* on.
3. The panels reference the index pattern with the id `wazuh-alerts-*`, which every Wazuh install creates. The export leaves that index pattern out on purpose, so importing does not overwrite the target's copy.

## Traps met while building it

- **`rule.mitre.tactic`, not `rule.mitre_tactics`.** Both names are in the index; the underscore one is empty in every alert here, so a chart on it shows 100% missing values.
- **Changing a Terms field can switch *Show missing values* off**, which silently hides the alerts that have no value. Check the toggle after every field change.
- **A text field as an extra Terms bucket splits the counts.** With `rule.description` as a third bucket, Count was per description, and rules whose description carries a variable (100202's Suricata signature, 100312's file path) were undercounted (100202 showed 5 instead of 21). The description is a *Top Hit* metric instead.
- **_Store time with dashboard_ has to be on in the save dialog.** The first export had `timeRestore: false`: the dashboard only looked right because the time was still in the browser's address bar.
