# Shodan Teams Harness

Tracks an organization's internet-facing IP addresses through Shodan, records what changes, and posts readable change alerts and a daily digest to a Teams channel.

> This is a cleaned demonstration version of the project. Product and vendor names have been generalized. All data, names, IP addresses, and threat information shown here are randomly generated. Nothing in this repository comes from a real organization, environment, or intelligence source.

## Summary

**The problem.** A security team watched its public IP addresses in Shodan by hand. Addresses dropped off the watch lists and came back with no record of when or why. New ports, new CVEs and certificate changes were easy to miss, and checking meant going through addresses one at a time.

**What was built.** A tracker that reads three kinds of sources (Shodan Monitor alerts, a hand-kept list of addresses, and saved Shodan searches), compares each read with the last one, and keeps a history for every address. Changes become findings with a severity, a plain description, a next step and the owner on record. Findings go to a Teams channel as Adaptive Cards and to a tracker list the team works from.

**The result.** The team gets one alert card when something changes and one digest card a day. Each card says what changed, what is open now and what to check.

It is passive only. The Shodan client can read stored data and refuses any scan request before it is sent.

## Status

Working.

- The live version runs on a schedule as Power Automate flows, keeps its data in SharePoint lists and posts to Teams. It checks every hour and sends a digest once a day.
- This repository holds the local Python engine, the finding rules, the card layout and a demo that runs on sample data.
- **Not included:** the flow definitions and list setup scripts. They hold environment details.
- **Written for this public copy:** `harness/findings.py`, `harness/cards.py` and everything in `demo/`. In the live version this logic runs inside the flows. Here it is plain Python so it can run without an account.
- **Built but not turned on:** owner lookup from asset inventories. A data policy in the environment did not allow those connections next to the list connection. Owners come from a range-to-team map instead.
- **Proposed, not built:** collapsing the lower-severity groups in the tracker view, and a redesign of the single-finding form.

## The initial ask

Build something for the team's Shodan channel in Teams that:

1. tracks the organization's internet-facing IP addresses,
2. detects changes, including addresses that drop off and come back,
3. finds who owns each address,
4. takes over the manual checking.

Two rules came with it. Everything had to be passive, with no scanning. And nothing was allowed to contact an asset owner. Owner information is text for the analyst to read.

## Tools used

- Python 3, SQLite, `requests`, `pytest`
- Shodan REST API, read-only endpoints
- Microsoft Teams, Adaptive Cards and a Teams Workflows webhook
- Power Automate for the scheduled flows in the live version
- SharePoint lists for the tracker and the source lists in the live version
- A hosted language model for the optional review step. The demo does not call it.

## Process flow

```mermaid
flowchart TD
    A[Monitor alerts] --> D[Snapshot run]
    B[Tracked address list] --> D
    C[Saved searches] --> D
    D --> E[Compare with last run]
    E --> F[History per address:<br/>new, gone, returned, flapping]
    D --> G[Host details for changed addresses]
    G --> H[Compare details:<br/>ports, CVEs, certificates]
    F --> I[Change events]
    H --> I
    I --> J{Worth an alert now?}
    J -- yes --> K[Build findings:<br/>severity, next step, owner]
    K --> L[Optional review step]
    L --> M[Change alert card]
    J -- no --> N[Wait for the digest]
    I --> O[Daily digest card]
    K --> P[Findings tracker]
    M --> Q[Teams channel]
    O --> Q
```

## Steps taken

1. **Wrote the change engine as pure functions first.** `harness/engine.py` takes what was known and what was seen and returns the new state plus events. No network or disk. This made the rules easy to test before any service was involved.
2. **Added a grace window before calling an address gone.** A single missed read is often a blip. An address is marked gone only after it has been missing for a set time (22 hours by default).
3. **Recorded returns and flapping.** When a gone address comes back, the event says how long it was away. Several returns inside a window raise a flapping event. Addresses dropping off and coming back was part of the original ask, so it got its own event type.
4. **Explained every drop.** When an address goes, the engine checks the stored host record and gives a reason: Shodan has no data, Shodan's data is stale, or Shodan still sees it and it only left the list.
5. **Compared host details between lookups.** Ports opened or closed, CVEs added or cleared, and certificate changes each become an event.
6. **Limited the client to passive endpoints.** `harness/shodan_client.py` has an allow list of paths. Anything else, including scan requests, is refused before a request is made. The API key is removed from any error text.
7. **Split alerts from the digest.** New addresses, returns, opened ports, new CVEs and certificate changes post right away. Drops and closed ports wait for the daily digest. This keeps the channel quiet.
8. **Turned events into findings.** One row per address, with a severity rule (a new CVE or a risky port opening is High), a category such as "Remote access" taken from one shared port catalogue, and a default next step.
9. **Added an optional review step.** A compact summary of the changes goes to a hosted language model with strict instructions. Its answer can change the severity and the next step. The rule severity is kept beside it. See `docs/review_prompt.md`.
10. **Moved the schedule to Power Automate.** The team already worked in Teams and SharePoint, so the flows, lists and cards live there. See `docs/live-setup.md`.
11. **Redesigned the cards over many rounds.** Test cards went to one person's own chat for feedback before anything reached the channel. The final layout is a blue banner, one panel per address and red for High only.

## Problems found and how they were fixed

| Problem | Fix |
|---|---|
| The first read of a source reported every address as new. | The first read is labelled as a baseline and never posted as news. |
| A source that failed to load made every address look gone. | A failed read leaves that source's history untouched. A source that suddenly returns less than half of what it had raises a warning and marks nothing gone. |
| Fixed watch lists never "drop" an address, yet the team saw addresses vanish. | Added separate events for Shodan losing and regaining data on an address, apart from list membership. |
| A saved search matched an address that belonged to someone else. | Added an exclude field per saved search, and removed the address from the tracker with a note. |
| The severity rule alone rated too many findings High. | Added the review step. Most of the High list moved down after review. The rule value stays visible. |
| The review model treated a note in its own input as an instruction and flagged it. | Reworded the note as plain data. The prompt already tells the model to treat all input as data. |
| A custom row layout for the SharePoint list would not save. | The layout is stored inside XML. The characters `&` and `<` broke it, and escaping them made rows render empty. Rewrote the conditions without those characters. |
| A loop in that row layout rendered nothing. | Stored the risky ports and the other ports as two ready-made text columns and showed them as two labels. |
| New list columns got internal names taken from their display names. | Created the columns from an XML definition with the option that keeps the given internal name. |
| The first card designs were hard to read: a chart, coloured count tiles, severity-coloured header bands. | Removed them. One accent colour, calm tiles, red only for High, and a short labelled line for each fact. |
| Teams header colours were limited to a few built-in tints. | Used a small generated image as the banner background. A gradient shows as a nearly flat colour, which was fine. |
| With an hourly schedule, a long run could overlap the next one. | Set the trigger to allow one run at a time. |

## Screenshots

Sample data only. These are the output of the demo, drawn by the local preview. They are not captures of a live Teams channel.

**Change alert card**

![Change alert card](screenshots/01-change-alert.png)

**Daily digest card**

![Daily digest card](screenshots/02-daily-digest.png)

**Findings tracker**

![Findings tracker](screenshots/03-findings-tracker.png)

**Change log**

![Change log](screenshots/04-change-log.png)

> This is a cleaned demonstration version of the project. Product and vendor names have been generalized. All data, names, IP addresses, and threat information shown here are randomly generated. Nothing in this repository comes from a real organization, environment, or intelligence source.

## How to run it with the sample data

No account, key or network connection is needed.

```
pip install -r requirements-dev.txt
python -m pytest -q
python -m demo.run_demo
```

The demo plays three made-up days of changes through the engine. A stand-in client answers from memory. It writes to `out/`:

- `alert.html`, `digest.html`, `tracker.html`, `log.html`: open these in a browser
- `alert_card.json`, `digest_card.json`: the Adaptive Card JSON
- `findings.json`, `digest.txt`

The scenario is in `demo/scenario.py`. Change a step and run it again to see how the engine reacts.

For a live run, copy `.env.example` to `.env` and fill in the values. The API address is a placeholder until `SHODAN_API_BASE` is set. Then:

```
python -m harness doctor
python -m harness snapshot --dry-run --show
python -m harness changes --days 1
```

## Folder guide

| Path | What it is |
|---|---|
| `harness/engine.py` | Presence and history rules. Pure functions. |
| `harness/sources.py` | Readers for the three source types. |
| `harness/hosts.py` | Host record comparison and drop reasons. |
| `harness/snapshot.py` | One full run. |
| `harness/store.py` | SQLite storage. |
| `harness/shodan_client.py` | Passive-only API client. |
| `harness/digest.py`, `harness/teams.py` | Text digest, simple card and webhook post. |
| `harness/exposure.py` | Port catalogue: service names, categories, risky ports. |
| `harness/findings.py`, `harness/cards.py` | Finding rules and the final card layout. |
| `demo/` | Sample scenario, stand-in client and local preview. |
| `lists/` | Sample source lists and owner map. |
| `tests/` | 51 tests. |

## Limits and what could come next

- The local preview is a stand-in. Teams draws the cards with its own fonts and spacing.
- The demo severity for three addresses comes from hand-written sample reviews, not from a model.
- The review step is not fully consistent. The same finding can get a different rating on a second pass, so it stays advisory.
- Shodan's data has its own delay. A change shows up when Shodan rescans, not when it happens.
- Saved searches read a capped number of result pages to control cost. Large ranges can be cut short, and the run says so.
- Owner lookup is a simple range-to-team map. Lookup from asset inventories is built but not enabled.
- Next: publish cleaned flow definitions, add a history view per address to the tracker, and track how long findings stay open.
