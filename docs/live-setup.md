# How the live version is put together

This page describes the shape of the live setup in general terms. The flow definitions and list setup scripts are not in this repository.

## Parts

- **Two scheduled flows in Power Automate.** A snapshot flow runs every hour, one run at a time. A digest flow runs once a day.
- **SharePoint lists.** One list each for tracked addresses, saved searches, presence history, host records, change events, findings and the owner map.
- **A Teams channel.** The flows post Adaptive Cards there.
- **A review prompt.** An optional step that sends a summary of each finding to a hosted language model. See `review_prompt.md`.

## Snapshot flow

1. Read the sources.
2. Compare with the presence list. Write new, gone, returned and flapping events.
3. Look up host details for changed addresses. Write port, CVE and certificate events.
4. For each address with alert-worthy events, create or update one finding. Fill in severity, category, ports, CVE count, next step and owner.
5. Run the review step on that finding. If it fails, keep the rule severity.
6. Post one alert card for the run.

## Digest flow

1. Read the open findings and the last 24 hours of events.
2. Build the digest card: counts, what is exposed, the findings to look at first.
3. Post it, even on a quiet day.

## Design choices

- **Flows are generated from code.** A script builds the flow definitions, so a change to a card or a rule is one edit and one deploy. The same script can send a test card to one person's own chat before anything reaches the channel.
- **One port catalogue.** Cards, list columns and the review input all read the same table of port names and categories. `harness/exposure.py` is that table.
- **Text is stored ready to show.** The list row layout cannot loop over values, so the risky ports and other ports are saved as two finished strings.
- **Owner information is text only.** Nothing mentions, assigns or messages an owner.
- **Exclusions live with the search.** Each saved search has an exclude field for addresses that match but belong to someone else.
