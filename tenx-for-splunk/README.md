# Log10x App

The Log10x App lets Splunk search, chart and alert on compact events. The 10x Receiver, a container that runs beside Fluent Bit, Fluentd or a heavy forwarder, rewrites each event in a shorter form before Splunk indexes it, so Splunk's licence counts fewer bytes for the same events, and Splunk indexes every event. This app, installed on the search heads and the instances that parse the events, gives the short form its field names, keeps the template records, and rebuilds the original text at search time. The app runs on Splunk Enterprise 9.4 through 10.6 and Splunk Cloud Platform (checked on 10.7 and 10.8 with plain compact events).

[Deploying the Receiver](https://doc.log10x.com/apps/receiver/deploy/) is described in the Log10x documentation. [Setup in Short](#setup-in-short) lists the steps on the Splunk side, and [Getting Started](#getting-started) checks each stage.

## Table of Contents

- [Overview](#overview)
- [Splunk Licence Terms](#splunk-licence-terms)
- [Architecture](#architecture)
- [Where the Receiver Runs](#where-the-receiver-runs)
- [Budgets by Splunk Sourcetype](#budgets-by-splunk-sourcetype)
- [Lines Over a Budget in a Raw Table or a Federated Dataset](#lines-over-a-budget-in-a-raw-table-or-a-federated-dataset)
- [Lines Above a Budget in a Compact Index](#lines-above-a-budget-in-a-compact-index)
- [Installation](#installation)
- [Configuration](#configuration)
- [Usage](#usage)
- [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver)
- [Fields of the Original Sourcetype](#fields-of-the-original-sourcetype)
- [Which Searches Change When a Source Moves](#which-searches-change-when-a-source-moves)
- [What to Install on Each Tier](#what-to-install-on-each-tier)
- [Getting Started](#getting-started)
- [Technical Reference](#technical-reference)
- [Troubleshooting](#troubleshooting)

---

## Overview

### What the App Does

For a source with a field profile on its Receiver, a compact event carries the fields the vendor's Splunk add-on reads, written into the event text as short `code|value` pairs: the labelled form. The app's search-time rules give each pair its field name, so field searches, `stats` and `tstats` by field, CIM data models and detections that read fields run as typed on the compact events, under the original sourcetype.

A search for a word or a phrase of the original text, or a command that reads `_raw`, starts with the `tx` macro, which returns each compact event as the text the Receiver read. A source without a field profile arrives as plain compact events, and searches by field or by word on it go through `tx`.

The app stores the template records the Receiver sends in a KV store collection, checks each against its id, and shows on its Overview and Health pages what arrives and what expands.

### The Labelled Form

Each compact event in the labelled form is one line: `~(`, the id of its template (10 letters and digits), the mark `!` of indexed fields, the event's time as an epoch, and its values as `code|value` pairs. A code is two characters from one fixed list of field names, shipped with the engine and the app (`tools/label-codes.tsv` in the repository). A name the list does not carry is written in full. A key that joins codes with `+` gives each of those fields the pair's value. A `_` pair carries a value that no field names. A value with a space, `"`, `|` or `=`, or an empty value, is written in double quotes.

The Receiver writes a short list of fields by name instead, such as `EventCode=4663`, when the value has no space, `"`, `|` or `=`. On these fields `TERM(EventCode=4663)` and `| tstats count where index=<index> by PREFIX(eventcode=)` work as typed.

Splunk breaks words at `|`, so where the raw text bounds the value of a field the profile names with white space, quotes or XML tags, a search for that value as a whole word, `TERM()` included, finds compact events as it finds raw ones.

A Windows Security event 4663 in XML, 1,341 bytes with invented values, is written as these 494 bytes:

```
~(DtwAbArubl! 1772460311482913000 EventCode=4663 AE|4663 AD|FS01.corp.example AH|0x8020000000000000 AJ|Microsoft-Windows-Security-Auditing AL|12800 AR|jdoe AP|CORP AT|S-1-5-21-1111111111-2222222222-3333333333-1104 AQ|0x4a2c1 AV+GE|C:\Windows\explorer.exe AU+G1|0x1a2c AX+GS|D:\Shares\Finance\budget-2026.xlsx AZ|File B1|%%4416 AccessMask=0x1 AY+AC|Security AB|4 AF|884213 AI|0 AK|0 AG|54849625-5478-4994-A5BA-3E3B0328C30D AM|1 AO|7316 AW|0x1f4 B2|S:AI _|2004 _|08 AN|2026-03-02T14:05:11.482913Z
```

| Pair | Fields at search time |
|---|---|
| `EventCode=4663` | `EventCode` |
| `AE\|4663` | `EventID` |
| `AD\|FS01.corp.example` | `Computer` |
| `AX+GS\|D:\Shares\Finance\budget-2026.xlsx` | `ObjectName` and `object_file_path` |
| `AV+GE\|C:\Windows\explorer.exe` | `ProcessName` and `process` |
| `AY+AC\|Security` | `ObjectServer` and `Channel` |
| `_\|2004 _\|08` | None: the year and month in the XML namespace |
| `AN\|2026-03-02T14:05:11.482913Z` | `event_time` |

The template record of `DtwAbArubl` carries the rest of the text once, with the number of the pair whose value goes in each place and a mark for the time. Filling those places with the event's values gives the line the Receiver read. The id is computed from the template's text, its time format and its zone, so the app checks each template record it receives against its id. [Labelled Compact Events](#labelled-compact-events) gives the record's format and the rules that read the pairs.

**Indexed fields.** The Receiver writes `!` after the template id of a labelled event, `~(<id>! <epoch> ...`. The Receiver option `compactFieldsIndexed` sets which templates carry the mark: `all`, the default, `json` for the templates with a field read from JSON text, or `none`. Where the app parses a marked event, on the indexers or the heavy forwarder, it writes each coded pair, and each pair written under its full name whose value has no quote or backslash, as an indexed field under its name when the event's original sourcetype indexes its fields on raw events, as Splunk indexes the fields of a JSON source with `INDEXED_EXTRACTIONS = json`. `tstats` by those fields then reads the compact events as it reads the raw ones. The fields are read from the event text, which Splunk stores as the Receiver wrote it, without the `!` where the sourcetype does not index its fields. The app ships the list of those sourcetypes, `_json`, `csv`, `psv`, `tsv`, `iis` and `exchange`, and a site adds its own in a file an upgrade keeps (see [Indexed Fields by Sourcetype](#indexed-fields-by-sourcetype)). Kubernetes JSON logs sent under `_json` keep the mark, so `tstats` by the keys the kubernetes-json profile names reads their compact events; the message and the other keys of the JSON text are read through `tx`. Every other labelled event takes its fields at search time.

### Measured Licence Bytes

Every event of each set below went through the Receiver with its field profile and was indexed on Splunk Enterprise 10.4.3, one node. The same events were also indexed raw.

**Counted by Splunk** is the bytes `license_usage.log` counted for the compact events and their template records, as a share of those it counted for the raw events. 47.7% means 47.7 bytes for every 100 bytes of raw events.

| Source | Events | What the set is | Sent as original text | Template records | Counted by Splunk, % of raw |
|---|---:|---|---:|---:|---:|
| Windows Security in XML (`XmlWinEventLog`) | 263,199 | 67 event codes from 112 hosts; 95.4% are event 4663, from Splunk's attack_data | 9,735 | 132 | 47.7% |
| Windows Security as classic text (`WinEventLog`) | 23,724 | 56 event codes from 18 hosts | 5,153 | 59 | 53.2% |
| Kubernetes application logs in JSON | 197,430 | The OpenTelemetry demo on Amazon EKS, 36 containers | 2 | 3,332 | 55.6% |
| Sysmon (`XmlWinEventLog`) | 2,963 | 19 Sysmon event codes from 23 hosts, from Splunk's attack_data | 165 | 53 | 62.6% |

The Receiver sends an event as its original text, at full size, when the pairs would not rebuild its text exactly, such as a value with a line break, or when the compact event would be more than 0.7 of the original's size (`compactFieldsMaxRatio` in the shipped profiles). Splunk searches events sent as original text as raw events ([Events Sent as Text](#events-sent-as-text)). A FortiGate line is already a list of `key=value` pairs, so in the same test the Receiver sent all 250,000 FortiGate traffic events and all 257,477 UTM events of one Boss of the SOC v1 firewall as original text, and Splunk counted them as raw.

A template record carries the text that every event of one template shares. The Receiver sends it the first time it writes an event of that template, and again after a Receiver start, a lost write or a new forward connection. A source whose events keep making new templates, such as one whose events name many distinct file paths or URLs, sends more template records than a source with a steady set of event shapes. The Overview page gives the reduction by index and source type, and `license_usage.log` gives the bytes of the `tenx_dml` index.

### How Each Source Is Searched

**As typed.** The class `REPORT-000tenxl` in `default/props.conf` gives each pair its field name at every search mode. REPORT classes run in the order of their names, and `REPORT-000tenxl` sorts ahead of the add-on's REPORT classes, so the add-on's aliases, calculated fields, lookups, event types and tags read the names they read on raw events. A search by field, a `stats` by field, a CIM data model and a detection read the compact events as indexed, with no `tx`.

Measured on the sets of [Measured Licence Bytes](#measured-licence-bytes), on Splunk Enterprise 10.4.3 with the Splunk Add-on for Microsoft Windows 12.0.0, the Splunk Add-on for Sysmon 5.0.1 and the Splunk Common Information Model 8.8.0, against the same events indexed raw:

- Fields as typed, at fast, smart and verbose mode: of the fields raw events carry, Windows XML 309 of 321, Windows classic 283 of 293, Kubernetes JSON 28 of 34 and Sysmon 202 of 206 hold the same values on the same events. The Kubernetes JSON events of this run were sent under the sourcetype `otel_k8s_json` with its `REPORT-000tenxl` line, so their fields were read at search time.
- `EventCode=<code> | stats count` at fast and smart mode: Windows XML 67 of 67, Windows classic 56 of 56, Sysmon 19 of 19.
- CIM data models: 41 of 41 datasets equal to raw by `tstats` count, and 53 of 53 dataset fields equal by value.
- Splunk's security_content Windows and Sysmon detections, run as written: 149 of 150 return the rows they return on raw, 93 of them with rows and 56 with none.
- `tx` text against raw by MD5: Windows XML 263,199 of 263,199, Windows classic 23,724 of 23,724, Kubernetes JSON 197,430 of 197,430, Sysmon 2,963 of 2,963.
- `_time`: for events dated within 2,000 days of indexing, Windows XML 263,190 of 263,190, Windows classic 11,251 of 11,251 and Sysmon 71 of 71, and Kubernetes JSON 134,723 of the 134,751 that carry a date and time in their text, the other 28 within 10 milliseconds.
- `tstats` on Kubernetes JSON fields, sent under `_json`: of the 197,430 events, the Receiver sent 197,428 compact and 2 as original text; on one Splunk Enterprise node, `tstats` by each of 22 Kubernetes keys returned the same rows over the 197,428 compact events as over the same events indexed raw.

On Splunk Cloud Platform 10.8.0.2, one node, with the Splunk Add-on for Microsoft Windows 12.0.0, the Splunk Add-on for Sysmon 5.0.2 and the Splunk Common Information Model 8.9.0, the app was checked over 20,000 Kubernetes JSON events sent under `_json`, 20,000 Windows XML, 5,000 Windows classic and 2,963 Sysmon events, each set indexed raw and compact. Each compact event was indexed under its original sourcetype, with the mark kept on the Kubernetes JSON events and removed on the others. `tstats` by 5 Kubernetes keys and the counts by event code were equal to raw; the fields as typed at fast and verbose mode (25 Kubernetes JSON fields, 30 of each Windows and Sysmon set) and the `tx` text by MD5 were equal to raw on every event; and of 20 security_content detections, 17 return the rows they return on raw and the other 3 the same rows, with `firstTime` and `lastTime` set by the [event time](#event-time-by-source) of events older than 2,000 days.

The Labelled Field Check saved search runs daily and shows its last result on the Health page.

**Through `tx`.** Searches that read the original text go through `tx`:

- A phrase of the original text in quotes, or `TERM()` of text that spans more than one value.
- A word of the text the events of one template share, such as a word of a Kubernetes log message: `tx` finds the templates that carry the word and expands their events.
- `rex`, `regex`, `xmlkv`, `spath` or any other command that reads `_raw`.
- The fields the add-ons read from the whole XML text: `EventData_Xml`, `System_Props_Xml`, `UserData_Xml` and `RenderingInfo_Xml`.
- On Kubernetes JSON logs, the message and the JSON keys outside the profile, and the event types and tags that match them. The fields of the kubernetes-json profile, such as `kubernetes.pod_name` and the pod's labels, read as typed.
- Any field or tag search on a source without a field profile, which expands every compact event in range ([Field and Tag Searches Through `tx`](#field-and-tag-searches-through-tx-on-a-source-without-a-field-profile)).

Write `tx` after the index and any metadata or time terms, in front of the search terms: ``index=app_logs `tx` error "payment failed"``. The words after it are ordinary SPL, applied to the rebuilt lines, and a command that reads the text, such as `rex`, `spath`, a phrase search or a regular expression, works on them as on raw events. A keyword typed without `tx` returns only the events where the word is a value, so the [search report](#which-searches-change-when-a-source-moves) gives `needs tx` to each saved search, alert and dashboard panel whose search terms contain a word.

**Event time.** A compact event's `_time` is the time the Receiver read from the event, written as the epoch after the template id ([Event Time by Source](#event-time-by-source)).

### Setup in Short

1. Install this app on the search heads and on the indexers or heavy forwarders that parse compact events, and restart Splunk on each ([What to Install on Each Tier](#what-to-install-on-each-tier)).
2. Create the `tenx_dml` index for template records, and on the HTTP Event Collector route a token whose allowed indexes include `tenx_dml` and the compact index.
3. Where the compact events are parsed, add this stanza to a `local/props.conf` of the app, so each compact event is indexed under the sourcetype its `tenx_sourcetype` names, and restart Splunk on each instance where it was added; on Splunk Cloud Platform, set it through the REST API and reload props and transforms ([Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)):

   ```
   [tenx_encoded]
   TRANSFORMS-tenx_type = tenx-original-sourcetype
   ```

   Where the CIM macros that name each model's indexes, such as `cim_Authentication_indexes`, list indexes, add the compact index to them.
4. The app's rules read compact events of the sourcetypes `XmlWinEventLog`, `WinEventLog`, `fortigate_traffic`, `fortigate_utm`, `stream:dns`, `stream:ip`, `stream:tcp` and `tenx_encoded`. Kubernetes JSON logs sent under `_json`, a sourcetype on the list of [Indexed Fields by Sourcetype](#indexed-fields-by-sourcetype), take indexed fields and need no line. For a sourcetype on neither list, such as a site's own Kubernetes JSON sourcetype, add one line to `local/props.conf` on the search heads:

   ```
   [my_sourcetype]
   REPORT-000tenxl = tenxl, tenxl-2, tenxl-any
   ```

   The line gives each code its field name at search time.
5. Start the Receiver with `receiverOptimize true`, `varMaxRecurIndexes 0`, `timestampZone UTC`, `timestampMaxPerObject 1` and `groupJoinLines false`, and with the source's field profile as the last argument ([Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver)). A labelled source that writes local time without an offset takes its own zone in place of UTC ([Timestamps](https://github.com/log-10x/splunk-app/blob/main/README.md#timestamps)). The image `log10x/edge-10x:1.1.184` ships the labelled profiles `windows-security-xml`, `windows-security-classic`, `sysmon`, `kubernetes-json` and `fortigate`.
6. Set the `tenx-events` macro to the compact indexes ([Pointing the Pages at Your Compact Events](#pointing-the-pages-at-your-compact-events)). The **Rebuild Field Replay When New** saved search builds the field replay of each original sourcetype within five minutes of its first compact events, and `| tenxreplay`, run once compact events are indexed, builds it at once ([Field Replay](#field-replay)).

---

## Splunk Licence Terms

Splunk's ingest-based subscription is sized by the daily volume of uncompressed data indexed, and the ingest counter of activity-based pricing draws down for "each GB of uncompressed data indexed". In `license_usage.log`, a compact event counts as its text, a template record as its whole text in the `tenx_dml` index, and the indexed field `tenx_sourcetype` as no bytes ([What Splunk Counts](#what-splunk-counts)). Splunk indexes compact events and template records as it indexes any other event, and its `license_usage.log` records both.

The app writes no event into any index: its template store, word cache and load state are KV store collections, and its replay macros and compiled alerts are configuration. This README states what Splunk indexes and counts, and gives no opinion on Splunk's licence terms; a question about a Splunk contract goes to Splunk.

---

## Architecture

### Data Flow

```
                                    +------------------+
                                    |   10x Receiver   |
                                    +--------+---------+
                                             |
                     +-----------------------+------------------------+
                     |                                                |
                     v                                                v
        +------------------------+                      +------------------------+
        | Templates (JSON)       |                      | Compact Events         |
        | sourcetype:            |                      | sourcetype:            |
        | tenx_dml_raw_json       |                      | tenx_encoded            |
        +------------------------+                      +------------------------+
                     |                                                |
                     v                                                |
        +------------------------+                                    |
        | Saved Search           |                                    |
        | "Consume KV"           |                                    |
        | (runs every 5 min)     |                                    |
        +------------------------+                                    |
                     |                                                |
                     v                                                |
        +------------------------+                                    |
        | Alert Action           |                                    |
        | tenx_dml_to_kv.py       |                                    |
        +------------------------+                                    |
                     |                                                |
                     v                                                |
        +------------------------+                                    |
        | KV Store               |                                    |
        | (tenx_dml)             |                                    |
        +------------------------+                                    |
                     |                                                |
                     +------------------------+-----------------------+
                                      |
                                      v
                           +--------------------+
                           | Search Time        |
                           | `tenx-inflate`      |
                           | macro expansion    |
                           +--------------------+
                                      |
                                      v
                           +--------------------+
                           | Original Events    |
                           | Restored           |
                           +--------------------+
```

### Components

#### Sourcetypes

| Sourcetype | Purpose |
|------------|---------|
| `tenx_dml_raw_json` | Receives template definitions as JSON: `{"templateHash":"...", "template":"..."}` |
| `tenx_encoded` | Encoded log events in format: `~<hash>,<var0>,<var1>,...`, or `~<hash>` for a template with no values |

#### KV Store Collection

The `tenx_dml` collection stores parsed template data with fields:

| Field | Type | Description |
|-------|------|-------------|
| `_key` | string | Template hash (primary key) |
| `pattern_hash` | string | Same as `_key` |
| `pattern` | string | Original template pattern |
| `pattern_parts` | array | Middle template segments (for mvzip reconstruction) |
| `part_0` | string | First template segment (before first variable) |
| `pattern_terminator` | string | Last template segment (after last variable) |
| `timestamp_format` | string | Splunk strftime format for timestamp reconstruction |
| `expand_unsafe` | string | Empty when the template can be expanded; otherwise the reason it cannot (`back-reference`, `multiple-timestamps`, `hash-mismatch`), and the `tenx-inflate` macro leaves its events compact |
| `pattern_search` | string | Searchable text of the template: separators removed, line breaks as spaces |
| `stored_hour` | string | The hour Consume KV last wrote the record (epoch seconds divided by 3,600) |

On the Splunk Cloud Platform trial, 6,753 stored templates took 21,280,456 bytes as the KV store's REST
API returns them, 6,161,197 bytes of it the `pattern` text.

#### Macros

| Macro | Purpose |
|-------|---------|
| `tenx-inflate` | Expands compact events to their original text |
| `tenx-inflate-debug` | Same as above but keeps intermediate fields for debugging |
| `tenx-message(1)` | Utility macro to display messages in search results |
| `tx` | Written after a search's index and time terms, in front of its words: searches compact events by what the original lines say (see Usage and [Fields of the Original Sourcetype](#fields-of-the-original-sourcetype)) |
| `tenx-events` | Where the compact events are: the index and sourcetype `tx` and the dashboards read |
| `tenx-result` | Typed alone, one row over the search's time range: the event count, the character counts, `text_saved_pct` and `reduction_pct` as on Overview, `not_expanded`, `license_bytes` and `verdict`. A `verdict` of `measured` means every event checked expanded |
| `tenx-raw-events` | Raw events of the same sources, such as those indexed before the Receiver, that `tx` returns as they are; names none by default (see [Raw Events from Before the Receiver](#raw-events-from-before-the-receiver)) |

#### Search Surfaces

| Surface | Purpose |
|---------|---------|
| `` `tx` <search> `` | Macro: searches compact events by what the original lines say, from the search bar, Dashboard Studio, saved searches and alerts (see Usage) |
| `tenxprefilter` | Generating command the `tx` macro runs once per search, in its subsearch, to select the compact events to expand; not typed |
| `tenxjobfield` | Generating command the `tx` macro runs in the subsearches of its later steps, to read back what `tenxprefilter` stored on the search; not typed |
| `tenxdictwarm` | Generating command the Keep Template Answers saved search runs, to keep the prefilter's template answers; not typed |
| `\| tx <search>`, `\| tenxsearch searchstring="..."` | Generating commands that run a rewritten search and write every event out through Python; kept so saved searches written with them keep working |
| `appserver/static/dashboard.js` + `javascript/search/tenx_search_hook.js` | Loaded on every classic dashboard in an app that carries `dashboard.js`; routes panel searches through `/tenx-search` |
| `/tenx-search` REST endpoint | Rewrites a search and returns an ordinary job id; what the dashboard hook calls |

#### Background Searches

Six saved searches run on a schedule, on the search head, as the app's scheduled searches, and Keep
Template Answers, which ships unscheduled, runs on its schedule once it is scheduled. The runs a
schedule gives are in the "Schedule" column and in the count below the table.

| Saved search | Schedule | What it reads and does | Grows with |
|--------------|----------|------------------------|------------|
| Consume KV | every 5 minutes | `\| makeresults` starts the alert action `tenx_dml_to_kv`, which reads the template records indexed since the last one it stored and stores each in the KV store when its text gives its template hash. A longer interval delays new templates and skips none | New template records since the last run |
| Recompile Compiled Alerts | every 15 minutes, after a Consume KV run that stores a new template, and after a field replay that changes what the search rewrite chooses for an index | Runs `tenxrecompile skip_unchanged=true`. A check first: the list of compiled alerts, three records of the KV store collection `tenx_kv_state` (the last full pass, the Consume KV checkpoint, and when Consume KV last wrote a template), and the macros, event types or tags when an alert's search can name them. When no template was written since the last full pass started, and the alerts, the app's settings and field replay units, those definitions and the app version give the digest that pass recorded, it stops there. Otherwise, and when an alert has a subsearch or the last full pass is a day old, it compiles each alert made on the Alerts page again so it picks up new templates: one search over every template record for each distinct word of the alerts, read once in the pass, except a word whose `tx` kept answer is complete, which takes that answer and the records stored in the last day, read once in the pass. Rewrites an alert only when its compiled form changed | The check: compiled alerts. A full pass: compiled alerts, their words, and stored templates |
| Rebuild Field Replay | every hour | Runs `tenxreplay`. A check first, on every run: one `tstats` by index, host, source, sourcetype and `tenx_sourcetype` over the compact events indexed in the last 7 days, of any event date; a read of the newest event of each sender, one search for each group of up to 200 senders whose newest events fall within one minute, over those seconds alone; a `walklex` over the lexicons of the buckets of the compact indexes that hold events of the last 7 days, the whole lexicon of each such bucket (Splunk reads the lexicon of a bucket with a merged lexicon or a single tsidx file); and REST reads of the configuration and of the templates stored since the last sample. When these give the digest the last rebuild recorded, it stops there. Otherwise, on its first run of each day, and after an app upgrade that changes the field replay, it rebuilds: a sample of up to 100,000 recent compact events of each original sourcetype and index not sampled before (or the events of the templates stored since, when they are at most 500); two `tstats dc()` per 400 indexed field names, one overall and one by `tenx_sourcetype`, over the compact events indexed since the last recorded count, from one hour before it, for the names an earlier count recorded, and over those indexed in the last 7 days for a name new to the record, such as one the `walklex` finds; one `tstats` over all time of the events of an original sourcetype the replay does not cover yet, or that no rebuild has seen for `replay_expire_days` days; three `tstats` over all time by original sourcetype and the sourcetype each event is indexed under, counting the compact events, those with a term that starts with `~`, and those with the term `~` alone; a test of every rule on made-up events; and the writes of the replay macros and of the names counted. When no count is recorded for the current `tenx-events` definition, the rebuild instead runs the `walklex` over every bucket of the compact indexes and counts every name over every compact event of all time; `\| tenxreplay full=true`, run by hand, does the same and drops the names no compact event carries any longer. On a new install, until one rebuild over compact events of every index time completes, the check and the rebuild read compact events of every index time, not the last 7 days | The check: compact events of the last 7 days, senders, and the buckets that hold events of the last 7 days. The rebuild: compact events of the last 7 days and those indexed since the last recorded count |
| Rebuild Field Replay When New | every 5 minutes | Runs `tenxreplay` as one `tstats` over the compact events indexed in the last ten minutes, and rebuilds only for an original sourcetype, or a sourcetype with a source, host or index, the replay does not cover yet, and once after an app upgrade that changes the field replay. The rebuild reads the compact events indexed in the last 7 days and counts the indexed field names as the hourly rebuild does. On a new install, until one rebuild over compact events of every index time completes, each run runs that rebuild; once it has completed, a run with nothing new to cover reads only the ten minutes | Compact events of the last ten minutes; a rebuild, as the hourly one |
| Template Store Integrity | daily at 04:23 | One search over every template record in `index=tenx_dml sourcetype=tenx_dml_raw_json` of all time, with every stored template appended by `inputlookup tenx-dml-lookup`; by template hash, it compares the MD5 of each stored `pattern` with the MD5 of each indexed template text and returns a row for each finding listed in [Template Store Integrity](#template-store-integrity). It writes nothing to the store, and as an alert it triggers when a run returns a row | Template records in `tenx_dml`, and stored templates |
| Labelled Field Check | daily at 05:41 | Runs `tenxlabelcheck` over the labelled compact events of five minutes ending ten minutes ago (see [Labelled Compact Events](#labelled-compact-events)): one search for the sourcetypes; for each sourcetype, two searches of at most 2,000 events at fast mode, one `fieldsummary` at verbose mode and one `stats` at fast mode; and, for all sourcetypes together, one `tx` search and one search for events whose id has no stored template over the window, and one read of the labelled template records Consume KV refused. As an alert it triggers when a row fails | Labelled compact events of the five minutes |
| Keep Template Answers | every 15 minutes once scheduled; ships unscheduled | Runs `tenxdictwarm`. One search of `_audit` for the searches of the last 20 minutes whose text contains `tx`, at most 5,000 distinct texts, reads and writes of the `tenx_dict_cache` collection and of the list of words searched in the last 7 days in `tenx_dict_warm`, both of which only admin and sc_admin read. Then, for the words of those searches and the words searched in the last 7 days, at most 1,000, the most recent first, in groups of 50: a word whose kept answer had its last full read under 24 hours ago reads only the template store records Consume KV wrote in the hours since that answer, from the KV store when they are at most 5,000, otherwise with one `inputlookup` of those hours; the words without a kept answer, or whose last full read is 24 hours old, take one `\| inputlookup tenx-dml-lookup` over every stored template for each group of up to 50. Each searched word is therefore in one read of the whole template store a day | Distinct searched words, at most 1,000; stored templates for each word's daily read |

With Keep Template Answers unscheduled, as it ships, the schedules give 698 runs a day: 288 each for
Consume KV and Rebuild Field Replay When New, 96 for Recompile Compiled Alerts, 24 for Rebuild Field
Replay and 1 each for Template Store Integrity and Labelled Field Check.

Three more run only by hand: **Backfill KV**, the same template load from the start of the index after the KV store was emptied or restored; **Template Store Gap**, which counts the template hashes indexed against those stored, as the Health page does; and **Template Store Writes**, which lists who wrote to the template store. Template Store Writes and Template Store Integrity are described in [Template Store Integrity](#template-store-integrity). **Compile Scheduled Searches** ships unscheduled; once scheduled, it compiles the scheduled saved searches of every app for compact events (see [SAVE_TIME_ALERTS.md](https://github.com/log-10x/splunk-app/blob/main/SAVE_TIME_ALERTS.md#compiling-every-scheduled-search)). The app's saved searches, those on a schedule and those run by hand, are read by the admin and sc_admin roles alone (`metadata/default.meta`).

The Overview and Health pages read the `tenx-events` macro; naming the compact index there (Installation step 6) sets what they read. The field replay and the Labelled Field Check read the indexes the macro names, or every index when it names none.

#### Python Scripts

| Script | Purpose |
|--------|---------|
| `tenx_prefilter.py` | The `tenxprefilter` command the `tx` macro runs |
| `tenx_job_field.py` | The `tenxjobfield` command the `tx` macro runs |
| `tenx_prefilter_parser.py` | Reads the words after `tx` as a search and builds the prefilter from them |
| `tenxsearch.py` | The `tenxsearch` generating command, and the search rewrite the `tx` command shares |
| `tx.py` | The `tx` generating command |
| `tenxrecompile.py` | The `tenxrecompile` command, run every 15 minutes by the Recompile Compiled Alerts saved search |
| `tenx_alert_recompile.py` | Recompiles managed alerts, each written back to its owner |
| `tenxcompile.py`, `tenx_compile_pass.py` | The `tenxcompile` command, run by the Compile Scheduled Searches saved search once it is scheduled: compiles the scheduled saved searches of every app, and puts them back |
| `tenx_search_builder.py` | Compiles a user search into a search over compact events |
| `tenx_spl_parser.py` | Grammar and AST for the search terms the builder rewrites |
| `tenx_search_manager.py` | Search jobs and the template dictionary lookups |
| `tenx_alert_compiler.py` | Save-time compile of an alert into native SPL |
| `tenx_dml_to_kv.py` | Alert action that populates KV store from template JSON |
| `tenx_dml_builder.py` | Core logic for parsing templates into KV-storable format |
| `tenx_util.py` | Utility functions (REST client, logging, config loading) |
| `tenx_tls.py` | The certificate check of each call the app's commands, endpoints and alert action make to splunkd, from `server.conf` |
| `tenx_consts.py` | Default configuration constants |
| `tenx_kv_intf.py` | KV store interface (get/create entries) |
| `tenx_template_hash.py` | The template hash the Receiver writes, computed from a template's text |
| `tenx_dict_warm.py` | The `tenxdictwarm` command, run every 15 minutes by the Keep Template Answers saved search once it is scheduled: keeps the `tx` prefilter's template answers for the words searched |
| `tenxreplay.py` | The `tenxreplay` command, run by the Rebuild Field Replay saved searches: writes the replay macros `tx` runs |
| `tenx_replay_builder.py` | Turns the props of the original sourcetypes into the replay macros |
| `tenxlabelcheck.py`, `tenx_label_check.py` | The `tenxlabelcheck` command, run daily by the Labelled Field Check saved search: checks the fields of labelled compact events at fast and verbose mode |
| `tenx_search_report.py` | Says which saved searches, alerts and dashboard panels change when a source moves to compact events (see [Which Searches Change](#which-searches-change-when-a-source-moves)) |

---

## Where the Receiver Runs

**Sources with index-time masks, filters or index routing go through the heavy forwarder.** Beside
a heavy forwarder, the heavy forwarder's index-time rules (index overrides, which route events to an index,
masks such as `SEDCMD` and `_raw` rewrites, and `nullQueue` filters) apply to the raw events before
compaction, and no HEC token is needed. The compact events carry the masked text, and events a
filter drops never reach the Receiver. In the other two arrangements, a filter, index route or host
rule that reads a field the field profile attaches acts on compact events when written as
`INGEST_EVAL` on the sourcetype they arrive under; a mask does not (see
[Index-Time Rules on Compact Events](#index-time-rules-on-compact-events)).

The Receiver runs in three arrangements, each with its own setup section:

| Arrangement | What happens | Setup |
|---|---|---|
| Beside a heavy forwarder | The heavy forwarder parses the events with its add-ons and writes the chosen sourcetypes to its ingest actions file destination; Fluent Bit and the Receiver on the same host compact them, and the heavy forwarder sends the compact events to the indexers with its own outputs | [Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder) |
| Beside Fluent Bit or Fluentd, sending to the HTTP Event Collector | Fluent Bit reads the logs and hands each record to the Receiver, then sends the template records and compact events to the HTTP Event Collector (HEC) | [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver) |
| Universal Forwarder relay lines | Fluent Bit writes the Receiver's compact events to files, with the attached fields and each event's time, and a Universal Forwarder reads them | [Universal Forwarder Relay Lines](#universal-forwarder-relay-lines) |

With the Receiver on each host, ahead of the heavy forwarder, those rules, and the index-time rules
of the original sourcetype on the indexers, apply to raw events only. Compact events are indexed as
the host wrote them, every value and every event included, and counted against the license. This
arrangement fits sources without index-time masks, and sources whose filters and routes are written
as `INGEST_EVAL` on an attached field.

The Receiver attaches fields from the text of the event it receives: the field profile's readers,
such as `xml` in `windows-security-xml`, read that text and the profile's `compactFields` name the
values attached. Beside a heavy forwarder the Receiver receives the text after the heavy forwarder's
masks, so an attached field carries the masked value. With the Receiver on each host, beside Fluent
Bit for the HTTP Event Collector or for relay lines, it receives the text as the host wrote it, and
the attached indexed fields carry the values as written.

### Index-Time Rules on Compact Events

An index-time rule in `props.conf` or `transforms.conf` reads the text and metadata of the event
Splunk parses. A compact event carries its template hash and its values; the constant text of the
line is in the template. The table gives what each rule did on 202 Windows Security XML events sent to the HTTP Event
Collector event endpoint of a one-node Splunk Cloud Platform trial. The raw events were sent under a sourcetype that carried the rule. The
same events compact, with the `windows-security-xml` profile, were sent in
three ways:

- under that sourcetype through `tenx-original-sourcetype` (see
  [Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype));
- with the same rule on the sourcetype they arrive under;
- with the rule written as `INGEST_EVAL` on a field the profile attaches, on the sourcetype they
  arrive under.

That sourcetype carried the index-time keys of `[tenx_encoded]`. Each count is the events where the
rule's outcome shows, out of the events the rule matches in the raw text.

| Rule | Raw events | Compact, original sourcetype | Same rule, compact sourcetype | `INGEST_EVAL` on an attached field |
|---|---|---|---|---|
| `SEDCMD` masking IPv4 addresses | 110 of 110 | 0 of 110 | 0 of 110 | Not run |
| `SEDCMD` masking `user@domain` names | 12 of 12 | 0 of 12 | 0 of 12 | Not run |
| `DEST_KEY = _raw` transform masking `TargetUserName` | 171 of 171 | 0 of 171 | 0 of 171 | Not run |
| `nullQueue` on `<EventID>4688<` | 36 of 36 | 0 of 36 | 0 of 36 | 36 of 36, on `EventCode` |
| `nullQueue` on text of a file path | 31 of 31 | 0 of 31 | 0 of 31 | 31 of 31, on `ObjectName` |
| Index route on `<Computer>` text | 13 of 13 | 0 of 13 | 0 of 13 | 13 of 13, on `Computer` |
| Index route on `MetaData:Host` | 13 of 13 | 0 of 13 | 13 of 13 | Not needed |
| Host from `<Computer>` text | 202 of 202 | 0 of 202 | 0 of 202 | 202 of 202, on `Computer` |
| Sourcetype from `<EventID>4688<` | 36 of 36 | 0 of 36 indexed | 0 of 36 indexed | 36 of 36, on `EventCode` |

On compact events indexed under their original sourcetype, that sourcetype's index-time rules acted
on none of the 202 events. A check pair, a `SEDCMD` that appends a word to every event and an
`INGEST_EVAL` that adds an indexed field, acted on 0 of 202 on the original sourcetype and on 202 of
202 on the sourcetype the compact events arrive under. Rules on that sourcetype run on every compact
event, and the masks there still matched none of their values, as the table shows. A filter or
route kept for compact events goes on the sourcetype they arrive under, written on an attached field
with `INGEST_EVAL` or on the event's metadata.

**Masks.** A mask goes before the Receiver. In compact text a value can travel as several values
(an IPv4 address as four), and the constant text around a value is in the template. The three masks
above matched no compact event they were meant for. Through `tx`, the masked values came back as
written. The attached fields carried them as indexed fields: `IpAddress` on 110 events and
`TargetUserName` on 171.

A `SEDCMD` written for values can also match a template hash. The `user@domain` pattern, placed on
the compact events' sourcetype, changed the hash of 8 other events, and `tx` returned those 8
compact with `tenx_expand_refused`.

The same 202 events were masked by the three rules before the Receiver read them. The Receiver's
compact events, their attached fields and its 32 template records contained none of the masked values.
Through `tx`, no event returned an unmasked value; 171 of 202 returned the masked text byte for
byte. The other 31 carry carriage returns in the source text (see
[What Splunk Indexes for a Compact Event](#what-splunk-indexes-for-a-compact-event)).

**Filters, routes and host.** A rule that reads a value from the text acts on compact events when it
reads the attached field instead, for example:

```
[tenx-drop-4688]
INGEST_EVAL = queue=if(EventCode=="4688", "nullQueue", "indexQueue")

[tenx-route-dc]
INGEST_EVAL = index=if(like(Computer, "ar-win-dc.%"), "dc_security", index)

[tenx-host-from-computer]
INGEST_EVAL = host=if(isnotnull(Computer), Computer, host)
```

This takes a Receiver profile that attaches the field. The examples were run on a sourcetype
without the `TRANSFORMS-tenx_type` line. A rule that reads metadata only, such as an index route on
the host, acted the same with the rule unchanged on the compact events' sourcetype.

**Sourcetype from the text.** `tx` applies a `DEST_KEY = MetaData:Sourcetype` transform of the
original sourcetype to the expanded text (see [Field Replay](#field-replay)). In the run, `tx`
returned 36 of 36 events under the rewritten sourcetype. The indexed sourcetype changed only with
the `INGEST_EVAL` form.

**Time.** The event endpoint takes each event's `time`. A `TIME_PREFIX` rule changed no raw event
there, so timestamp rules were not tested. Every compact event took the time written in its own
text, 202 of 202 in each compact set, from the app's `tenx-event-time` transform.

The Health page lists each original sourcetype in the compact indexes whose props on the search head
carry an index-time mask: a `SEDCMD-` key, or a `TRANSFORMS-` class whose transform writes `_raw`, in
a stanza shared with every app. `tenxreplay` records them in `masked_at_index_time`. The check reads
the search head's own `props.conf` and `transforms.conf`; masks set only on indexers or heavy
forwarders, `nullQueue` filters and index routing are not in it. A mask in the props of an original
sourcetype acts on that sourcetype's raw events; on its compact events it acted on none in the run
above.

---

## Budgets by Splunk Sourcetype

The Receiver's rate regulator gives each budget key its own cap, total and action. On the Fluent Bit
input, the regulator reads the key from the record's `kubernetes.container_name`, the Kubernetes
container name. A record from outside Kubernetes carries no such key, so every source on a Receiver
falls under one budget, and a `*` row in the cap file caps every source on that Receiver, security
sources included. Setting `rateReceiverContainerField sourcetype` gives the same single budget: the
regulator does not read a top-level `sourcetype` key of the record.

To give each sourcetype its own budget, write the sourcetype as the container name in the first
Fluent Bit process, ahead of its `forward` output. On the route of
[Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver), add one `modify` filter per input
and one `nest` filter for all of them:

```
[FILTER]
    Name              modify
    Match             src.app
    Add               k8s_container_name <sourcetype>

[FILTER]
    Name              nest
    Match             src.*
    Operation         nest
    Wildcard          k8s_*
    Nest_under        kubernetes
    Remove_prefix     k8s_
```

On the route of [Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder), each line of
the file destination carries `sourcetype`, `index` and `host`, and the first filter copies the key from
the line:

```
[FILTER]
    Name              modify
    Match             <tag of the input>
    Copy              sourcetype k8s_container_name

[FILTER]
    Name              nest
    Match             <tag of the input>
    Operation         nest
    Wildcard          k8s_*
    Nest_under        kubernetes
    Remove_prefix     k8s_
```

Writing `index` or `host` in place of `sourcetype` keys the budgets by index or by host. The cap,
total and action files then name sourcetypes in their first column, and the Receiver reads them from
the paths in `CAP_LOOKUP_FILE`, `TOTAL_LOOKUP_FILE` and `ACTION_LOOKUP_FILE`. A cap file with a `*` row
and a security sourcetype held out of every cap:

```
container,cap
app_kafka,1000000000
XmlWinEventLog,0
*,1000000000
```

The `kubernetes` key does not reach the index. The HTTP Event Collector outputs in this README send
`$log` as the event, or only the keys their last filter keeps, and on the heavy forwarder's route
`[tenx-record-unwrap]` makes the line's `event` the event text.

**A security sourcetype that is never capped.** With the key in place, a sourcetype is never capped
when the cap file has no row for it, no `*` row, and `rateReceiverAbsoluteCap` is unset. A row with a
cap of 0 exempts its sourcetype under a `*` row too.

**Compact for Splunk, full text for the bucket.** With `receiverOptimize true`, `outputSoftDrop true`
and the action `offload`, the lines under a budget reach Splunk as compact events and the lines over
it reach the bucket in full text. Template records go only to the Splunk side. `outputOffload true`
in place of `outputSoftDrop true` sends every line in full text.

These were checked with Fluent Bit 5.1.5 on a Kafka application log (`app_kafka`)
and on Windows Security events in XML (`XmlWinEventLog`), in the record shape of the HTTP Event
Collector route and in the file shape of the heavy forwarder's route, with files standing in for
Splunk and the bucket. Budgets were keyed by sourcetype, by index and by host, with a total of 1,500
events per 60-second window for the application sourcetype:

- In the window of a burst at 10 times its rate, the application sourcetype passed 1,500 of 8,401
  lines. The other 6,901 took the action set for it, compact or offload, and each offloaded line was
  equal to its original line. In the next window every line passed.
- With no row for `XmlWinEventLog`, all 4,200 lines of its own burst at 10 times its rate reached the
  Splunk side, with `receiverOptimize true` and without it.
- With a `*` row and a `*` total of 900 events, 900 lines of that burst passed and 3,300 were
  offloaded. With the row `XmlWinEventLog,0` added, all 4,200 passed.
- With `receiverOptimize true` and `outputSoftDrop true`, 14,695 of 14,695 passed records reached the
  Splunk side compact, and 6,900 of 6,900 offloaded lines reached the bucket equal to their originals.

**Against Splunk Cloud Platform.** On a one-node Splunk Cloud Platform 10.8.0.2 trial, the
OpenTelemetry demo's application logs from 36 services, 3,000 lines a second with the `kafka` service
at 10 times its rate for 150 seconds of a 450-second feed, went to the HTTP Event Collector in two
arms. In the first every line was sent. In the second the Receiver carried a total for `kafka` of
28,500,000 bytes per 60-second window in 6 slices, with the action `offload` and `outputOffload true`,
so the lines under the budget reached Splunk in full text. What Splunk counted:

| | Every line sent | Budget on `kafka` |
|---|---:|---:|
| Events indexed | 1,987,187 | 1,361,863 |
| Licence bytes in `license_usage.log` | 431,704,456 | 302,477,083 |

With the budget, the 1,987,368 lines fed came to 1,361,863 indexed, 625,323 `kafka` lines over the
budget written to a local folder standing in for the bucket, each equal to its original, and
182 empty lines, which neither arm indexed. Every line of the other 35 services was indexed. Of the
89,539 `kafka` lines after the burst, 853 were offloaded, all in the 60-second window in which the
burst ended. Each arm ran twice, with the same counts.

In both arms the requests to the HTTP Event Collector were joined into one body every 100 ms. splunkd
CPU through the burst, all splunkd processes from `_introspection` sampled every 10 seconds, with no
search run, in cores:

| splunkd CPU | Every line sent, runs 1 and 2 | Budget on `kafka`, runs 1 and 2 |
|---|---:|---:|
| Mean over the 150-second burst | 0.426 and 0.431 | 0.257 and 0.251 |
| Busiest clock minute of the burst | 0.435 and 0.438 | 0.268 and 0.252 |
| Mean over the rest of the feed | 0.247 and 0.238 | 0.240 and 0.243 |

These figures are for one node with 4 vCPU by `server/info`, 3,000 lines a second, and `kafka`, the one
service with a budget, at 10 times its rate for 150 seconds.

The Universal Forwarder relay route was not run.

---

## Lines Over a Budget in a Raw Table or a Federated Dataset

Two budget actions send a service's lines over its budget in full text to storage that Splunk Cloud
Platform searches from its Catalog, in the forms Splunk documents. The action `tier_down` sends them by
the HTTP Event Collector to a Machine Data Lake raw table (route A). The action `offload` writes them to
an S3 bucket the customer owns, laid out for a Federated Search for Amazon S3 dataset (route B).

**When to use each route.** Route A suits a stack enabled for Machine Data Lake, where the lines stay
in Splunk Cloud Platform and can be promoted from the Catalog into a new index. Route B suits a stack in
an AWS region with Federated Search for Amazon S3 activated, where the lines stay in the customer's
bucket and are searched in SPL2. A source that feeds Enterprise Security takes neither route, since
correlation searches, risk rules and data models read only what Splunk has indexed in an index (see
[Security Sources](https://github.com/log-10x/splunk-app/blob/main/README.md#security-sources)).

**The Receiver.** Start it with `outputSoftDrop true` added to the arguments of
[Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver), and key the budgets by sourcetype as
above. With `outputSoftDrop true`, the lines a `tier_down` or `offload` action takes leave the Receiver
in full text, marked with the action in `routeState`, and the lines under the budget stay compact. The
action file names the route of each sourcetype:

```
container,action
app_kafka,tier_down
linux_secure,offload
```

**Route A in Fluent Bit.** In the second Fluent Bit process, ahead of the compact events output, a
`rewrite_tag` filter moves the records marked `tier_down` to a tag of their own, which `Match tenx.src.*`
does not match. A `splunk` output sends them, with a token of their own, to the raw table:

```
[FILTER]
    Name                  rewrite_tag
    Match                 tenx.src.*
    Rule                  $routeState ^tier_down$ tenx-lake false
    Emitter_Storage.type  filesystem

[OUTPUT]
    Name              splunk
    Match             tenx-lake
    Host              <HEC host>
    Port              <HEC port>
    Splunk_Token      ${HEC_TOKEN_LAKE}
    event_index       ~.federated.<raw table>
    event_sourcetype  <sourcetype>
    event_key         $log
    TLS               On
    Retry_Limit       False
```

**Route B in Fluent Bit.** In the same process, a second `rewrite_tag` filter moves the records marked
`offload` to the bucket's tag, and an `s3` output writes one JSON object per line, with the text in
`log` and the record's time as a number in `time`, under a key whose `dt=` day is that time's UTC day:

```
[FILTER]
    Name                  rewrite_tag
    Match                 tenx.src.*
    Rule                  $routeState ^offload$ tenx-offload false
    Emitter_Storage.type  filesystem

[FILTER]
    Name              record_modifier
    Match             tenx-offload
    Remove_key        routeState

[OUTPUT]
    Name              s3
    Match             tenx-offload
    bucket            <bucket>
    region            <bucket region>
    s3_key_format     /app/dt=%Y-%m-%d/$UUID.jsonl
    use_put_object    On
    json_date_key     time
    json_date_format  double
    total_file_size   1M
    upload_timeout    10s
    store_dir         /state/s3-plain
```

For gzip objects, add `compression gzip` and end the key with `.jsonl.gz`.

**Other record shapes.** With Kubernetes metadata lifted to top-level keys by a `nest` filter, both
`rewrite_tag` filters take `Match_Regex ^tenx\.(?!tenx-template|tenx-stdout).*` in place of
`Match tenx.src.*`. For the heavy forwarder's file destination lines, the Receiver takes
`fluentbitInputMessageField event`, the raw table output takes `event_key $event` and
`event_sourcetype_key sourcetype` in place of `event_key $log` and `event_sourcetype`, and the `s3`
output takes `json_date_key false` in place of its two date lines, since each line carries a numeric
`time` of its own.

**In Splunk, route A.**

1. Confirm the stack is enabled for Machine Data Lake; Splunk's page says to contact Splunk Support
   before onboarding otherwise.
2. With a role such as admin or sc_admin, create the raw table: Catalog > Datasets > Create > Dataset >
   Machine Data Lake (MDL), then define, permissions, data landing and review.
3. Under Settings > Add Data > Monitor > HTTP Event Collector, create a token with
   `~.federated.<raw table>` as its default index and in its allowed indexes. This is the token of the
   raw table output.
4. To search, open the raw table in the Catalog and select Search or Open in search.

**In Splunk, route B.**

1. Have the Amazon S3 option of Federated Search activated; Splunk's page says this takes a Splunk
   sales representative.
2. Under Catalog > Connections > Create > Connection, copy the custom trust policy into an IAM role
   tagged `splunk-assumable-role` = `true`, and paste the role's ARN.
3. Create a dataset on `s3://<bucket>/app/` as JSON, Gzip or uncompressed, with the partition `dt` and
   the time field `time` in the format `%UT`, and apply the dataset's resource access policy to the role.
4. To search, write SPL2 on the Search page.

**What was checked.** The Receiver ran between two Fluent Bit 5.1.5 processes with these blocks,
and each record shape took 4,000 lines of a `tier_down` sourcetype and 1,500 of an `offload` one. All
36 checks passed, 12 per shape:

| Shape | Raw table events, of 4,000 | `tier_down` lines under the budget | Bucket lines, of 1,500 | `offload` lines under the budget |
|---|---:|---:|---:|---:|
| HTTP Event Collector record (`log`) | 3,807 | 193 | 1,409 | 91 |
| Kubernetes record | 3,614 | 386 | 1,318 | 182 |
| Heavy forwarder file destination line | 3,931 | 69 | 1,467 | 33 |

Every raw table event went to `/services/collector/event` with the raw table's token and the index
`~.federated.<raw table>`, and equalled one input line, with equal bytes; no other event carried a
`~.federated.` index. Every bucket line was one input line with a numeric `time` on its key's `dt=`
day, and the gzip objects read back equal to the plain ones.

These blocks were checked against a stand-in HTTP Event Collector endpoint and an S3-compatible store,
with host, port, TLS, tokens, bucket and the store's endpoint pointed at them; they were not run on a
live Machine Data Lake table or Federated Search dataset. Splunk's pages for these features do not
state how lines landed in a raw table, promoted from it or searched in a federated dataset are licensed
or billed, or whether SVC applies.

---

## Lines Above a Budget in a Compact Index

The Receiver gives each service a budget per window. A compact index keeps the lines above that
budget in Splunk, searchable through `tx`, at a lower indexing cost than the main index. The lines of
a service within its budget reach the main index as written, under their original sourcetype, and the
lines above it reach the compact index as compact events. The compact index takes
them under the sourcetype `tenx_compact_index`, which indexes no word of their text, only each event's
template id and original sourcetype, and `tx` reads them back as the original events. Search the
compact index through `tx`: a keyword or field filter typed against it without `tx` returns no event.

The route is the one of [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver), with three
changes: the first Fluent Bit process names each record's service, the Receiver runs with the budget
files and `outputSoftDrop true` in place of `receiverOptimize true`, and the second Fluent Bit process
sends the lines above the budget to the compact index.

**Setup.**

1. Create the compact index, an events index, on the indexers. Install this app on the indexers or
   heavy forwarders that parse its events and on the search heads
   ([What to Install on Each Tier](#what-to-install-on-each-tier)). The HTTP Event Collector token
   may write to `tenx_dml`, the main index and the compact index.
2. Start the Receiver with the budget files and `outputSoftDrop true`, and leave `receiverOptimize`
   unset, so that a line within its budget leaves the Receiver as written:

   ```sh
   docker run -d --name tenx-receiver --network container:tenx-fluentbit-in \
     -e CAP_LOOKUP_FILE=/policy/caps.csv -e TOTAL_LOOKUP_FILE=/policy/totals.csv \
     -e ACTION_LOOKUP_FILE=/policy/actions.csv -v <policy folder>:/policy:ro \
     log10x/edge-10x:1.1.184 \
     @run/input/forwarder/fluentbit @apps/receiver outputSoftDrop true varMaxRecurIndexes 0 \
     timestampZone UTC timestampMaxPerObject 1 groupJoinLines false rateReceiverResetIntervalMs 60000 \
     @run/fields/kubernetes-json.yaml
   ```

   The policy folder has three files keyed by service. The total is what a service may send to the
   main index per window, in bytes of the record Fluent Bit hands to the Receiver; the cap bounds each
   pattern of the service in the same unit, and with a cap equal to the total the service's largest
   patterns move to the compact index first. The action `compact` makes each line above the budget a
   compact event marked `"routeState":"compact"`, and every other line is marked `"routeState":"pass"`.
   A service with no cap row has no budget, and all its lines reach the main index.
   `rateReceiverResetIntervalMs` sets the window, 4 minutes unless set.

   ```
   caps.csv                      totals.csv                    actions.csv
   container,cap                 container,total               container,action
   checkout,8000000              checkout,8000000              checkout,compact
   cart,2500000                  cart,2500000                  cart,compact
   ```

3. In the first Fluent Bit process, give each record its service. The Receiver reads the service from
   the record's `kubernetes.container_name`. A record whose `log` text is a Kubernetes JSON line
   carries the name only inside that text, so two filters copy it to the record, ahead of the
   `forward` output:

   ```
   [FILTER]
       Name              parser
       Match             src.app
       Key_Name          log
       Parser            k8s_container_name
       Reserve_Data      On
       Preserve_Key      On

   [FILTER]
       Name              nest
       Match             src.app
       Operation         nest
       Wildcard          k8s_*
       Nest_under        kubernetes
       Remove_prefix     k8s_
   ```

   with this parser in `tenx-parsers.conf`:

   ```
   [PARSER]
       Name    k8s_container_name
       Format  regex
       Regex   "kubernetes":\{"container_name":"(?<k8s_container_name>[^"]*)"
   ```

   A record that already carries the `kubernetes` map, as Fluent Bit's `kubernetes` filter writes it,
   needs neither filter. Outside Kubernetes, key the budgets as in
   [Budgets by Splunk Sourcetype](#budgets-by-splunk-sourcetype).
4. In the second Fluent Bit process, a `rewrite_tag` filter moves the records marked `compact` to the
   tag `tenx-compact`, which `Match tenx.src.app` does not match. The main output sends the rest under
   the original sourcetype, and the compact index output sends the compact events with
   `tenx_sourcetype` as an indexed field:

   ```
   [FILTER]
       Name                  rewrite_tag
       Match                 tenx.src.app
       Rule                  $routeState ^compact$ tenx-compact false
       Emitter_Name          route_compact
       Emitter_Storage.type  filesystem
       Emitter_Mem_Buf_Limit 0

   [OUTPUT]
       Name              splunk
       Match             tenx.tenx-template
       Host              <HEC host>
       Port              8088
       Splunk_Token      ${HEC_TOKEN}
       TLS               On
       TLS.Verify        Off
       event_index       tenx_dml
       event_source      fluent-bit-tenx
       event_sourcetype  tenx_dml_raw_json
       Retry_Limit       False

   [OUTPUT]
       Name              splunk
       Match             tenx.src.app
       Host              <HEC host>
       Port              8088
       Splunk_Token      ${HEC_TOKEN}
       TLS               On
       TLS.Verify        Off
       event_index       <main index>
       event_sourcetype  <original sourcetype>
       event_host        $host
       event_source      $source
       event_key         $log
       Retry_Limit       False

   [FILTER]
       Name              modify
       Match             tenx-compact
       Add               tenx_sourcetype <original sourcetype>

   [OUTPUT]
       Name              splunk
       Match             tenx-compact
       Host              <HEC host>
       Port              8088
       Splunk_Token      ${HEC_TOKEN}
       TLS               On
       TLS.Verify        Off
       event_index       <compact index>
       event_sourcetype  tenx_compact_index
       event_host        $host
       event_source      $source
       event_key         $log
       event_field       tenx_sourcetype $tenx_sourcetype
       Retry_Limit       False
   ```

   `event_host $host` and `event_source $source` apply where the records carry those keys; otherwise
   set them as in [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver). The Receiver sends
   the template records to `tenx_dml` as on every route.
5. Name the main index's events of the budgeted sources in the `tenx-raw-events` macro, in the indexed
   form, so that one `tx` search returns the lines of both indexes
   ([Raw Events from Before the Receiver](#raw-events-from-before-the-receiver)):

   ```spl
   index=<main index> sourcetype::<original sourcetype>
   ```

   Where the `tenx-events` macro names indexes, add the compact index to them
   ([Pointing the Pages at Your Compact Events](#pointing-the-pages-at-your-compact-events)).
6. Give every role that searches the main index read access to the compact index. `tx` runs as the
   user who searches, so a role that cannot search the compact index reads none of its events.

**Searching.** Read every line of a budgeted service with one search over both indexes:

```spl
(index=<main index> OR index=<compact index>) `tx` failure
```

`tx` returns the events of the main index as indexed and expands those of the compact index to their
original text. Every filter on the lines above budget, by a word or by a field, goes through `tx`. A count
by fields of the source's field profile with no filter reads the fields as typed and needs no `tx`:

```spl
index=<compact index> | stats count by kubernetes.container_name, stream
```

**Alerts, reports and dashboards.** A search that counts every line of a budgeted service reads both
indexes: add the compact index to its index terms, and add `tx` where it filters by a word or a field.
A search that reads the main index alone counts the lines within the budget.

**Counts, the audit search and Health.**

- `` | `tenx-compact-index-lines` `` lists the events in compact indexes in the time range, per index,
  source and original sourcetype, from the index metadata; the Compact Index Lines saved search runs it.
- `` <search> | `tenx-compact-index-beside` `` puts beside each source a search returned the number of
  its lines in the compact index in the same time range.
- The Compact Index Searches Without tx saved search runs daily and alerts on any row: it lists the
  searches recorded in `_audit` that name a compact index, or an index pattern such as `app_*` that
  covers one, without `tx`. It lists a search by the index terms typed in it. Keep the compact index
  out of every role's default indexes and name it in the search text, so that every search of it is
  listed.
- The Health page counts the lines above budget in compact indexes (check 10) and the searches the audit search
  lists (check 11), with a table of those searches when there are any.

---

## Installation

### Prerequisites

- Splunk Enterprise 9.4 through 10.6, or Splunk Cloud Platform (checked on 10.7 and 10.8 with plain compact events; see [Splunk Cloud Platform](#splunk-cloud-platform)). Compact events in the labelled form were checked on Splunk Enterprise 10.4.3 and 10.6.2.5 and on Splunk Cloud Platform 10.8.0.2, one node
- Splunk's own Python 3: the app's scripts set `python.required = 3.13`, which Splunk 10.2 and later read, and `python.version = python3`, which Splunk 10.1 and earlier read (`default/app.conf`, `commands.conf`, `restmap.conf` and `alert_actions.conf`)
- The 10x Receiver at release 1.1.184 or later
- Admin access to install apps

### Installation Steps

1. **Choose where the Receiver runs.** When the source's raw events depend on a heavy forwarder's
   index-time masks, `nullQueue` filters or index routing, the Receiver runs beside that heavy
   forwarder ([Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder)); otherwise
   it runs beside Fluent Bit or Fluentd, sending to the HTTP Event Collector, or writing relay lines
   for a Universal Forwarder. [Where the Receiver Runs](#where-the-receiver-runs) compares the
   three, and [Index-Time Rules on Compact Events](#index-time-rules-on-compact-events) gives what each rule does on compact events.

2. **Install the package file** on the search heads and on the instances that parse compact events
   (the heavy forwarder, in the first arrangement; see
   [What to Install on Each Tier](#what-to-install-on-each-tier)):
   ```bash
   $SPLUNK_HOME/bin/splunk install app tenx-for-splunk-<version>.tar.gz
   ```

   In a shell without a Splunk login, add `-auth <user>:<password>`.

3. **Restart Splunk** on each of those instances, before any Receiver starts:
   ```bash
   $SPLUNK_HOME/bin/splunk restart
   ```

4. **Verify installation:**
   - Navigate to Settings > Apps in Splunk Web
   - Confirm "Log10x App" appears in the app list

5. **Create the template index:**
   - Create an index named `tenx_dml` where events are stored: on a standalone instance
     `curl -k -u admin https://localhost:8089/services/data/indexes -d name=tenx_dml`, on an indexer
     cluster a `[tenx_dml]` stanza with `repFactor = auto` in an `indexes.conf` of the cluster
     bundle. Templates arrive there as `tenx_dml_raw_json` and count against the Splunk licence
     like any indexed event. Compact events (`tenx_encoded`) go to any index.

6. **Point the app at your compact index:** set the `tenx-events` macro to the compact index.
   Every `tx` search and the Overview and Health pages start from this macro, so it decides which
   indexes they read. The field replay and the Labelled Field Check read the indexes it names, or
   every index when it names none. See
   [Pointing the Pages at Your Compact Events](#pointing-the-pages-at-your-compact-events).

7. **Load templates already indexed:** run the backfill search once, see
   [Loading Templates Indexed Earlier](#loading-templates-indexed-earlier).

### Upgrading

Install the new package over the installed app with the command of step 2 on the search heads and
on every indexer and heavy forwarder that parses compact events, and restart Splunk on each before
any Receiver that writes the labelled form starts. The app keeps its local settings: the `tenx-events`
macro, saved search schedules and the template collection. Upgrade the app before the Receiver, so
that the app knows every field code the Receiver writes. A code the app does not know gives no field of
its name (on the FortiGate sourcetypes, a field named for the code). The Labelled Field Check runs daily
over the events of its window and names on the Health page any such code it meets there. `tx` rebuilds
those events from their templates.

The first run of Consume KV after an upgrade reads every template record in the index again and
checks each stored text against its hash (see [Template Store Integrity](#template-store-integrity)).

Where the app is uninstalled and the new package then installed, the way an uploaded app was
replaced on a Splunk Cloud Platform trial stack, Splunk removes the app's KV collections and local
settings with the app, and the template records stay in the template index. The first run of
Consume KV after the install stores them again. Until that run, `tx` returns compact events as indexed. Set the
`tenx-events` macro again, as in step 6, with any other setting the app held in `local/`.

Where the `tenx-events` macro was never set, the pages and `tx` read the indexes each role
searches by default; set it to the compact index. A `tenx-events` macro set before the upgrade
keeps its value. Add `tenx_sourcetype::*` to its sourcetype clause, as in the default, so
`tx` also reads compact events that carry `tenx_sourcetype` under another sourcetype.

The app carries no field map tool. Where a field map is installed, move its source off the map
before upgrading the app:

1. Start its Receiver with `receiverOptimize true`, without `compactReceiverLookupFile` and the
   edited compact configuration.
2. Send its events with `event_sourcetype tenx_encoded`.
3. Stop the scheduled `check`, and remove the field map app and its floor app from every instance.
4. Remove any schedule given to Field Map Events Without Fields. Without its search, Splunk logs a
   warning for it at each restart.

Searches on the fields of that source then use `tx`, as for any compact source (see
[Which Searches Change When a Source Moves](#which-searches-change-when-a-source-moves)).

### Keeping History Readable

Compact events expand with the `tenx-inflate` macro, which is SPL and a lookup on the `tenx_dml`
KV store collection. The app is open source under the MIT license and makes no outbound calls, so
compact history stays readable with this app alone, whether or not a Receiver still runs.

- **Templates.** The template records, plain and labelled, stay in the `tenx_dml` index, and the
  template store (the `tenx_dml` collection) is rebuilt from them, from the start of the index, with
  `| makeresults | sendalert tenx_dml_to_kv param.from=0` (see
  [Loading Templates Indexed Earlier](#loading-templates-indexed-earlier)). A Receiver writes each
  template record with the first event of its template after it starts, so keep the `tenx_dml`
  index at least as long as the longest-kept index of compact events plus the longest time a
  Receiver runs between restarts, and include the collection in the KV store backups.
- **Fields of the original sourcetype.** The field replay keeps an original sourcetype's fields
  while compact events of that sourcetype remain in the indexes `tenx-events` names.
  `replay_expire_days` in `tenx_config.conf` (400 by default; 0 keeps them forever) sets when a
  sourcetype with no compact event left, and unseen for that many days, loses them.
- **Moving a source back to raw.** Send its events raw again and name them in the
  `tenx-raw-events` macro: one `tx` search then returns the compact events of the earlier period
  and the raw events of the later one (see
  [Raw Events from Before the Receiver](#raw-events-from-before-the-receiver)).

#### Re-expanding History to Raw

One search reads compact events through `tx` and writes the expanded events into another index as
new events, each with its own text, `_time`, host, source and original sourcetype. Create the
destination index first. The search, as checked, with the compact index `m_sec_10x` and the
destination `m_reexp_hec`:

```spl
search index=m_sec_10x `tx` | eval sourcetype=coalesce(tenx_sourcetype, sourcetype) | fields _time host source sourcetype | collect index=m_reexp_hec output_format=hec | stats count
```

`output_format=hec` makes `collect` keep each event's `_time`, host, source and sourcetype; the
`eval` gives events indexed as `tenx_encoded` their original sourcetype from `tenx_sourcetype`.
Without `output_format=hec`, `collect` gives the events the time they were written. The text is the
original line as `tx` returns it: through Fluent Bit, with LF line ends and a final LF (see
[Technical Reference](#technical-reference)). The final `stats count` returns one row, the number
of events written.

The re-expanded events are new data, and Splunk counts their text against the licence under
their original sourcetype. The compact events and their template records stay where they are and
stay counted as before.

On a large index, run the search one time slice at a time, an hour or a day, with `earliest` and
`latest` before `` `tx` `` (`` index=<compact index> earliest=-30d@d latest=-29d@d `tx` | ... ``), and
compare each slice's count with `| tstats count where index=<compact index>` over the same range.
`collect` adds events and replaces none, so a slice run twice is written twice.

### Directory Structure

```
tenx-for-splunk/
├── app.manifest                 # Workloads, for slim partition
├── appserver/static/            # dashboard.js, the search hook, the Alerts page script
├── bin/                         # Python scripts, see Python Scripts above
├── default/
│   ├── alert_actions.conf       # Alert action definition
│   ├── app.conf                 # App metadata
│   ├── collections.conf         # KV store schema
│   ├── commands.conf            # The tenxprefilter, tenxjobfield, tx, tenxsearch, tenxrecompile, tenxcompile, tenxreplay and tenxdictwarm commands
│   ├── macros.conf              # SPL macros, including tx
│   ├── props.conf               # Sourcetype definitions
│   ├── restmap.conf, web.conf   # The /tenx-search and /tenx-alert endpoints
│   ├── savedsearches.conf       # Consume KV, Backfill KV, Template Store Gap, Template Store Integrity,
│   │                            # Template Store Writes, Recompile Compiled Alerts, Compile Scheduled Searches,
│   │                            # Rebuild Field Replay, Rebuild Field Replay When New, Keep Template Answers
│   ├── searchbnf.conf, server.conf  # Command help; tenx_config and tenx_replay replicated in a search head cluster
│   ├── tenx_config.conf         # App configuration
│   ├── transforms.conf          # Field extractions and lookups
│   └── data/ui/                 # Dashboards and navigation
├── lib/                         # splunklib and parsimonious, see THIRD_PARTY_NOTICES
├── metadata/
│   └── default.meta             # Permissions
├── README/                      # alert_actions.conf.spec, savedsearches.conf.spec,
│                                # tenx_config.conf.spec, tenx_replay.conf.spec
├── static/                      # App icons
├── LICENSE
└── THIRD_PARTY_NOTICES
```

---

## Configuration

### Main Configuration (tenx_config.conf)

Located at `$SPLUNK_HOME/etc/apps/tenx-for-splunk/default/tenx_config.conf`:

```ini
[config]
# KV store collection name
collection_name = tenx_dml

# Placeholder for timestamp in templates
timestamp_placeholder = __TENX_TS__

# Character separating variables in templates
variable_separator = $

# Store a template only when its text gives its template hash
verify_template_hash = true
```

### Modifying the Saved Search Schedule

The "Consume KV" saved search runs every 5 minutes by default. To adjust:

1. Navigate to Settings > Searches, reports, and alerts
2. Find "Consume KV" in the Log10x App
3. Edit the cron schedule as needed

Or modify `savedsearches.conf`:

```ini
[Consume KV]
cron_schedule = */5 * * * *
search = | makeresults
dispatch.earliest_time = -1m
dispatch.latest_time = now
```

Each run stores every template record indexed since the last one it stored, so a longer interval delays
new templates and skips none.

### Loading Templates Indexed Earlier

Every five minutes the **Consume KV** saved search stores every template record indexed since the last
one it stored, and a run that stops is continued by the next. Its first run after an install or an
upgrade reads every template record in the index. To load them again after the KV collection was emptied
or restored, run this as a user with the admin or sc_admin role:

```spl
| makeresults | sendalert tenx_dml_to_kv param.from=0
```

The **Backfill KV** saved search holds the same search; the **Run** button does not fire its alert
action, so run the search above. A run that stops before it ends leaves stored what it
finished, and the next run continues; the Health page shows the last run that did not finish.

The Health page counts the template hashes indexed against those stored; `tx` warns
when Consume KV failed, is still loading, or has not run for fifteen minutes.

### Template Store Integrity

**Who writes the store.** The `tenx_dml` collection, its lookup `tenx-dml-lookup`, the prefilter's
cache and the shared macros are writable by the admin and sc_admin roles alone
(`metadata/default.meta`). The Consume KV search of the app writes the template records into the
collection.

**What Consume KV stores.** Each template record carries a template hash, which the Receiver
computes from the template text. Consume KV computes the same hash from the text of each record it
reads (`bin/tenx_template_hash.py`) and stores the record only when the two agree. The
first text stored under a hash stays, and a different text that arrives under that hash later is
listed and left out of the store. A template sent again with the stored text, as every Receiver
does after a restart, writes nothing. Each record left out goes to the `tenx_dml_refused`
collection with its reason (`hash-mismatch` or `hash-conflict`), index time, host and source, and
the Health page lists it. When Consume KV reads a stored text again and that text does not give its
hash, as the first run after an upgrade does for every stored text, the record is marked
`hash-mismatch`: its events stay compact with `tenx_expand_refused=hash-mismatch` until a record
that gives the hash replaces it. The setting is `verify_template_hash = true` in
`tenx_config.conf`.

**Receiver releases.** The app supports the Receiver from release 1.1.184.

**The index record.** Every template record the Receiver sends is indexed in the `tenx_dml` index
as sourcetype `tenx_dml_raw_json`, and the app reads those records without changing them. They are
the reference the store is checked against and rebuilt from.

**The check.** The **Template Store Integrity** saved search, which Health runs as check 7 when
**Run check 7** is chosen on the page, compares template text only: by template hash, the MD5 of each
stored record's `pattern` with the MD5 of the `template` text of every template record in the index,
of all time. The search lists three findings, each with the first
index time, host and source of every text involved and whether that text is the stored one:

- a stored record whose `pattern` differs from the text of every record indexed under its hash;
- a stored record with no template record in the index;
- a hash with two or more different texts in the index.

The saved search runs daily at 04:23 over all time, as an alert that triggers when a run returns a
row.

**The audit report.** The **Template Store Writes** saved search lists the writes to and deletions
from the `tenx_dml` collection that splunkd's access log records
(`index=_internal sourcetype=splunkd_access`), with time, user, action, record key and status, and
the searches that write to the collection or its lookup with `outputlookup`, from the `_audit`
index. The report lists each batch write of Consume KV under the user that ran it. The report reads the last seven days by default; set the time range to the
audit period, within the retention of those two indexes.

**What to back up.** The `tenx_dml` index, kept as described in
[Keeping History Readable](#keeping-history-readable), and the `tenx_dml` and `tenx_dml_refused` KV
store collections.

### Who Reads the Templates

As shipped, every role can read the template text, plain and labelled, in the `tenx_dml` collection and
its lookup `tenx-dml-lookup`. The `tenx_dml_refused` collection and its lookup `tenx-dml-refused-lookup`, which
keep the first 2,000 characters of each text Consume KV left out, are read by the admin and sc_admin
roles alone (`metadata/default.meta`). The two lookups are shared with every app, and `tenx_dml`
reaches the indexers in the knowledge bundle (`default/collections.conf`). A template record does not
name the index of its compact events, so a role that reads the collection reads the templates of every
compact index, those of indexes the role cannot search included. The template records in the `tenx_dml`
index carry the same text and are read by the roles that search that index.

`tx`, the search rewrite and the Health page read the templates with the rights of the user who
runs them, so a role needs read access to `tenx_dml` and `tenx-dml-lookup` to expand compact events.
To keep the templates to named roles, add these stanzas to `metadata/local.meta` of the app on each
search head (through the deployer for a search head cluster), with the roles that search every compact
index in place of `<role>`, and restart Splunk:

```ini
[collections/tenx_dml]
access = read : [ admin, sc_admin, <role> ], write : [ admin, sc_admin ]
export = system

[transforms/tenx-dml-lookup]
access = read : [ admin, sc_admin, <role> ], write : [ admin, sc_admin ]
export = system
```

Through the REST API, as a user with the admin or sc_admin role, the same permissions are a POST to
the `acl` path of each object with `owner=nobody`, `perms.read`, `perms.write=admin,sc_admin`, and
`sharing=app` for a collection
(`/servicesNS/nobody/tenx-for-splunk/storage/collections/config/tenx_dml/acl`) or `sharing=global`
for a lookup (`/servicesNS/nobody/tenx-for-splunk/data/transforms/lookups/tenx-dml-lookup/acl`).

### Adding Custom Sourcetypes for Compact Events

To use 10x with custom sourcetypes, add to `props.conf`:

```ini
[my_custom_sourcetype]
REPORT-tenx = tenx-hash-vars-extraction
```

This applies the field extraction that parses compact events into `tenx_hash`, `tenx_var_0`, and `tenx_vars` fields.

### Pointing the Pages at Your Compact Events

Every `tx` search and the Overview and Health pages start from the `tenx-events` macro, so it
decides which indexes they read. The field replay and the Labelled Field Check read the indexes it
names, or every index when it names none. Its default,
`(sourcetype::tenx_encoded OR tenx_sourcetype::*)`, names no index: it finds the app's sourcetype,
and every event that carries `tenx_sourcetype`, in the indexes the searching role searches by
default. Set it to the compact index, and add any custom sourcetype, under **Settings > Advanced
search > Search macros**. Write each sourcetype in the indexed form `sourcetype::`, which matches
every event beside the prefilter `tx` adds:

```spl
index=my_compact_index (sourcetype::tenx_encoded OR sourcetype::my_custom_sourcetype OR tenx_sourcetype::*)
```

Raw events of the same sources, such as those indexed before the Receiver, are named in a second
macro; see the next section.

### Compact Events Under the Original Sourcetype

Sources with a field profile take this mode. An add-on keys its event types, tags and field rules on its
sourcetype, so its data models do not read compact events indexed as `tenx_encoded`. In this mode the
Receiver writes the fields the add-on reads into each compact event as `code|value` pairs (see
[Labelled Compact Events](#labelled-compact-events)), and the instances that parse the compact events
index each one under its original sourcetype. [Search Cost on Compact Events](#search-cost-on-compact-events)
lists the searches that then read the compact events without `tx`, and those that take it.

The setup is the same on Splunk Enterprise and Splunk Cloud Platform except for step 3.

**Step 1. Give the Receiver the source's field profile.** Add the profile to the Receiver's arguments,
such as `@run/fields/windows-security-xml.yaml`. The image `log10x/edge-10x:1.1.184` ships
the labelled profiles `windows-security-xml`, `windows-security-classic`, `sysmon`, `kubernetes-json`
and `fortigate` in `/etc/tenx/config/pipelines/run/fields/`. One Receiver takes one profile. Sources of
one sourcetype that take different profiles, such as Windows Security and Sysmon, both
`XmlWinEventLog`, are routed by `source` to a Receiver each.

**Step 2. Send `tenx_sourcetype` as an indexed field.** Each compact event carries its original
sourcetype in the indexed field `tenx_sourcetype`: on the route of
[Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver), the `splunk` output's `event_field`
sends it, and on the file routes the app's parsing rules set it from each line (see
[Sources and Routes](#sources-and-routes)).

**Step 3. Add the props line where the compact events are parsed.** On Splunk Enterprise, add it to a
`local/props.conf` of the app on the indexers or the heavy forwarder that parse them, and restart
Splunk on each, before the Receiver sends the source's compact events:

```
[tenx_encoded]
TRANSFORMS-tenx_type = tenx-original-sourcetype
```

On Splunk Cloud Platform, set the same key through the REST API as a user with the sc_admin role: a
POST to `/servicesNS/nobody/tenx-for-splunk/configs/conf-props/tenx_encoded` with
`TRANSFORMS-tenx_type=tenx-original-sourcetype`, then a GET of `/services/configs/conf-props/_reload`
and `/services/configs/conf-transforms/_reload`. Through Splunk Web's REST proxy, the path follows the
stack's address and `/en-US/splunkd/__raw`.

An event that carries `tenx_sourcetype` is then indexed under its first value, once the rules of
`tenx_encoded` have parsed it. Set `tenx_sourcetype` to the sourcetype the raw events are searched
under, after any rename the add-on makes while it parses them. To limit the rule to some sources, put
the line in a `[source::<source>]` or `[host::<host>]` stanza in place of `[tenx_encoded]`.

Turn it on only for sources whose Receiver writes the fields that the add-on's event types and models
read; without them, an event can count in a model with those fields empty. For a sourcetype outside
those the app's rules read, add the line of [Labelled Compact Events](#labelled-compact-events)
on the search heads.

**Step 4. Check.** Over the compact index, `| tstats count where index=<compact index> by sourcetype`
counts the source's compact events under the original sourcetype, and `| tenxlabelcheck`, run as a
user with the admin or sc_admin role, compares the fields of each sourcetype's labelled events at fast
and verbose mode. Where the CIM macros that name each model's indexes, such as
`cim_Authentication_indexes`, list indexes, add the compact index to them.

**Keyword searches in this mode.** A search on the attached fields and a data-model search return
what raw returns. A keyword typed without `tx` returns only the events where the word is a value,
under the raw sourcetype's name and with no message, so free-text search on these sources goes
through `tx`. The search report gives `needs tx` to each saved search, alert and dashboard panel
whose search terms contain a word (see
[Which Searches Change When a Source Moves](#which-searches-change-when-a-source-moves)); a search
typed in the search bar runs as written.

`tx` and the dashboards find these events by `tenx_sourcetype` and expand them like other compact events.

### Labelled Compact Events

A field profile with `compactFieldsForm: labelled` makes the Receiver write an event's fields into its
text, after the id of its template (10 characters) and the mark `!` of indexed fields:

```
~(<id>! <epoch> EventCode=4688 AD|ws01.corp.example CB|"cmd /c "set A=1" && B=2" _|918273
```

Each pair is a field and its value. The field is written as its two-character code from
`tools/label-codes.tsv`, or under its own name when the file has no code for it. A value that contains a
space, `"`, `|` or `=`, or is empty, is in double quotes. A `_` pair carries a value of the template that no
field names.

The Receiver writes a short list of fields by name instead, such as `EventCode=4688`, when the value has no space, `"`, `|` or `=`. On these fields `TERM(EventCode=4688)` and `| tstats count where index=<index> by PREFIX(eventcode=)` work as typed.

Splunk breaks words at `|`, so where the raw text bounds the value of a field the profile names with white space, quotes or XML tags, a search for that value as a whole word, `TERM()` included, finds compact events as it finds raw ones.

The Receiver sends the template as a template record in its labelled encoding, on the path of every
template record:

```
{"templateHash":"<id>","templateEncoding":"labelled","template":["<text>",0,"<text>",-1,"<text>"],"timestampFormat":"<format>","timestampZone":"<zone>"}
```

`template` alternates the event's literal text with the index of the pair whose value goes between,
and `-1` for the timestamp; one index may appear twice. `timestampFormat` comes with a template that
contains the timestamp. `timestampZone` comes with it when the Receiver reads the timestamp as local time
in a zone other than UTC, such as `America/New_York`; without it, the timestamp is in UTC.

Consume KV checks the id against the template's text, format and zone, and stores the template in the
template store (`tenx_dml`) under its id, marked `template_encoding=labelled`. A record whose id does
not match is refused as `template-id`. Consume KV keeps the template first stored under an id: a record
whose id is stored with another template is listed on the Health page as `hash-conflict`.

`tx` rebuilds each event from the template its id names, with the timestamp in the template's zone. An
event that `tx` returns in its compact text carries `tenx_expand_refused`:

- `no-template`: its template is not stored;
- `label-values`: it lacks a value its template needs;
- `no-timestamp-format`: its template contains the timestamp with no format, or in a zone that the search
  head running Consume KV cannot read.

Consume KV reads a zone from the search head's time zone files. When it cannot read a zone, the events
of that template stay compact and show on the Health page as `no-timestamp-format`.

Search-time rules give a labelled event its fields by name, at every search mode and without `tx`: the
class `REPORT-000tenxl` in `default/props.conf`, on the sourcetypes of the shipped profiles. Its
transforms `tenxl` and `tenxl-2` each read half of the codes in one pass over the pairs, and `tenxl-any`
reads every name written in full. Each fails at the first character of a text that does not start with
`~(`, so an event that is not labelled costs one failed match for each. For a labelled event indexed under
another sourcetype, copy the line from the `[XmlWinEventLog]` stanza into `local/props.conf`:

```
[my_sourcetype]
REPORT-000tenxl = tenxl, tenxl-2, tenxl-any
```

The engine marks a labelled event with `!` after the id (`compactFieldsIndexed`: by default every
labelled template). Index-time rules give a marked event its fields as indexed fields when its original
sourcetype indexes its fields as a raw event does, so `tstats` reads them as it reads the fields a JSON
source indexes with `INDEXED_EXTRACTIONS = json`: the class `TRANSFORMS-tenxl` on `tenx_encoded`. They run
where Splunk parses the compact events, on an indexer or a heavy forwarder, whatever sourcetype the event
is then indexed under. The first transform of the class, `tenxi-contract`, removes the mark unless the
first value of `tenx_sourcetype` is one of the sourcetypes it lists (see
[Indexed Fields by Sourcetype](#indexed-fields-by-sourcetype)). An event whose mark is removed
gets its fields at search time and indexes no pair. Each field is read from the event text, which
Splunk stores as the Receiver wrote it, without the mark where `tenxi-contract` removed it. Each REGEX of the class requires the mark, so an unmarked event fails at its first
characters. Each codes transform holds the codes that share a first character and writes fields only
for an event with a pair of one of them. The ruleset `RULESET-~tenxl` then removes the empty fields and keeps the outer quotes of a
value that has them. A site's own index-time rules, in a TRANSFORMS class or in a
ruleset, run on every compact event, marked or not, and on raw events. A name written in
full is indexed when its value is bare and holds no backslash. The search-time rules read only unmarked events
and the index-time rules only marked ones, so no field gets a value from both.

REPORT classes run in the order of their names, and `REPORT-000tenxl` sorts ahead of the add-on's REPORT
classes, so the add-on's aliases, calculated fields, lookups, event types and tags read the names they read
on raw events.

The Windows and Sysmon add-ons read some fields from the XML text of a raw event. Two more classes give a
labelled event the same fields from its pairs: `REPORT-000tenxl_win` on `source::XmlWinEventLog:Security`
gives `dest`, `dest_ip`, `src_ip`, `app`, `rule`, `dest_port`, `object_attrs` and `SystemTime`, and
`REPORT-000tenxl_sysmon` on the Sysmon source splits `Details` into `RegistryValueType` and
`RegistryValueData`, from which the Sysmon add-on computes `registry_value_type` and `registry_value_data`.

The classic Windows Security profile writes each line of the message under its section and key, such as
`Subject.Account_Name`. On `source::WinEventLog:Security`, `REPORT-00tenxl_classic` gives a labelled event
the fields Splunk and the Windows add-on give the raw text: each key as one field with a value for each
line, in the order of the text, such as `Account_Name`, and the fields the add-on reads from the text, such
as `Subject_Account_Name`, `Target_Account_Name`, `src_nt_domain`, `src_subject_security_id`, `process_id`,
`vendor_privilege`, and `src`, `dest` and `app` in events 5156 and 5157. `REPORT-msad_actions_tenxl_classic`
gives `msad_action` in events 4781 and 4912. A labelled event has no `event_time`, which the add-on reads
from the date at the start of the text, and no `MSADChangedAttributes`, which spans several lines; `tx`
gives it both. Its `Message` and `body` are the first line of the message, through `tx` as well.

A labelled event searched under its original sourcetype keeps the fields these rules give it. `tx`
marks it (the `tenx-label-read` macro), rebuilds its `_raw`, and runs no field replay on it; the field
replay adds only the fields the add-on reads from the text into fields it names, such as `EventData_Xml`,
`event_time` and `MSADChangedAttributes`, and gives the event the event types and tags of its rebuilt
text. A labelled event of a sourcetype read as JSON at search time (`KV_MODE = json`) names only some of
its keys as pairs; `tx` reads the other keys from its rebuilt text with `spath`. A marked event,
of a sourcetype that indexes its fields, takes through `tx` the fields the same event carries when
indexed raw. On any other labelled event `tx` clears the fields these rules gave it (the `tenx-label-clear` macro), so the
field replay gives it the fields of its original text alone. The clearing names every field these rules
give, so a search that runs it reads all of them from each labelled event at any search mode; when every
labelled compact event is indexed under its original sourcetype, the Rebuild Field Replay saved searches
rewrite `tenx-label-clear` to clear nothing. When every compact event of an original
sourcetype is labelled and indexed under it, the Rebuild Field Replay saved searches write only those
text rules for it.

The Labelled Field Check saved search runs daily as admin and shows its last result on the Health page.
For each sourcetype with labelled events, it compares the fields at fast and verbose mode, lists events
whose id has no stored template and labelled template records Consume KV refused, and names any code
the app does not know. The check fails when compact events of an original sourcetype sit in indexes the
`tenx-events` macro does not name, when it names any, or have no field replay.

#### Indexed Fields by Sourcetype

The rule `tenxi-contract` in `default/transforms.conf` lists the sourcetypes whose labelled events take
indexed fields: `_json`, `csv`, `psv`, `tsv`, `iis` and `exchange`, the sourcetypes Splunk ships with
`INDEXED_EXTRACTIONS`. The list is part of the rule, so the `_indexers` package carries it. To index the
fields of another sourcetype, or to stop indexing those of a listed one:

1. On the indexers and heavy forwarders that parse the compact events and on the search heads, copy the
   `[tenxi-contract]` stanza to `local/transforms.conf` of this app and change the list in its `in(...)`,
   such as `"_json", "csv", "psv", "tsv", "iis", "exchange", "my_kv_sourcetype"`. Restart the indexers
   and heavy forwarders.
2. For a sourcetype taken off the list, add its `REPORT-000tenxl` line to `local/props.conf` on the search
   heads, as in setup step 4, so that its fields are read at search time:

   ```
   [_json]
   REPORT-000tenxl = tenxl, tenxl-2, tenxl-any
   ```

An upgrade replaces the app's `default` folder and keeps its `local` folder, so the site's stanza stays in
place; compare it with the new default stanza after an upgrade. Check 9 of the Health page names each
sourcetype of compact events whose props index its fields with `INDEXED_EXTRACTIONS` and that the rule does
not list. An XML extraction such as the Windows add-on's `XMLKV-WINEVT` indexes fields only with
`XML_INDEXED_EXTRACTIONS_PIPELINE = typing`; under its default, `-`, the fields are read at search time.

### Raw Events from Before the Receiver

A source that sent raw events before the Receiver was installed keeps them in its index, next to
its compact events. `tx` reads the compact events (`tenx-events`) and the raw events the
`tenx-raw-events` macro names. That macro names none by default, so a search over both periods
returns only the compact events. To have one search return both, name the raw events there by
index and sourcetype, in the indexed form:

```spl
index=web (sourcetype::access_combined OR sourcetype::fortigate_traffic)
```

Raw events come back as they were indexed, with the fields Splunk gives them; compact events are
expanded to their original text (see
[Fields of the Original Sourcetype](#fields-of-the-original-sourcetype)). Only `tx` reads this
macro; the dashboards and the field replay read `tenx-events` alone.

When the indexes a `tx` search reads hold raw events of the original sourcetype of its
compact events, in its time range, and `tenx-raw-events` does not name them, the search shows a
warning. The check needs compact events that carry `tenx_sourcetype` (see
[Fields of the Original Sourcetype](#fields-of-the-original-sourcetype)); without it, set the
macro when a source moves to the Receiver.

### Events Sent as Text

The Receiver sends an event as its own text, without a template, in the same
stream as the compact events, when the event is 65,535 characters or more. With a field profile it
also does so, as the field options in its `pipelines/run/transform/fields/config.yaml` state, when:

- the field readers cannot be sure of the event's fields;
- a value is longer than `compactFieldsMaxValue`, 1,000 UTF-8 bytes by default;
- a value holds a character that `compactFieldsUnsafeChars` matches, by default any control character;
- the record already has the key the fields are written under (`compactFieldsKey`).

With a labelled profile it also does so when:

- a field has more than one value;
- a value or the timestamp, written back, differs from its text in the event, or a value contains a
  line break or a `"` followed by a space and a `key=`;
- the template's fields and variables cannot be laid out as pairs, as when a field's text cuts a
  variable;
- a field that a `.*` entry adds has a name read from the event, or a name that cannot be a key and
  is not in the codes file.

Such an event carries the `tenx_sourcetype` its route gives it: the filters of
[Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver) add it to every record, and for
FortiGate read it from the line's `type=`. Where the props line of
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype) is set,
the event is then indexed under its original sourcetype with its whole text; elsewhere it is indexed
as `tenx_encoded`. A compact event starts with `~`; an event sent as text never does, so the app
tells the two apart by that first character. Like a compact event, it has no `punct`.

The Receiver's Forward output, which Fluent Bit, Fluentd and Vector read back, starts every compact
event with `~`. A compact event that reaches Splunk without it is returned as it is, as text.

The `tx` macro, the `| tx` command, the dashboard hook and compiled alerts find such an event by the
words of its text and return it as it is, without `tenx_expand_refused`. Its `_time`, and through
the `tx` macro its fields, are those of a compact event of the same line. Under a sourcetype that
indexes the keys of JSON text at the input (`INDEXED_EXTRACTIONS = json`, such as `_json`), Splunk
indexes no key of such an event and reads none at search time, so a search finds it by a key only
through `tx`, which reads the keys of its text with `spath`. The dashboard counts it in its
event totals and shows these events as one row, `(sent as text)`, in its template tables.

A log line that itself starts with `~` is never sent as text: the Receiver makes its template on
first sight, and `tx` expands it back to the line. A raw event named in `tenx-raw-events` whose
text starts with `~` is read as a compact event: when no template has the text before its first
comma as its hash, it comes back as it is, with `tenx_expand_refused` set to `no-template`.

---

## Usage

### Searching Compact Events

A compact event holds a template hash and the event's variable values; the constant words
live in the KV Store. A word that exists only in a template is not in the index, so a plain
keyword search over compact data finds the events where the word is a value and misses the
others. Search compact data with the `tx` macro.

**The `tx` macro**, in the search bar, Dashboard Studio panels, saved searches and alerts.
Write it in front of the search terms, after the index and any metadata or time terms:

```spl
index=myindex earliest=-4h `tx` "payment failed" NOT retry status=500 | stats count by host
```

Written after the index, `tx` reads the compact events of that index alone; an index written after
`tx` filters the events `tx` returns from every index. On one index of Splunk Enterprise 10.4.3, one
node, `tx` "FLUENT" after the index returned 20 events in 10 seconds and scanned 20; with the index
after `tx`, the same 20 took 290 seconds and scanned 93,838.

The words after `tx` are ordinary SPL, applied to the expanded lines. Phrases,
`field=value`, `field IN (...)`, wildcards at the start or end of a word, `NOT`, `OR`, `AND`
and parentheses behave as on the original data, with Splunk's precedence. The fields
are the ones Splunk extracts from the original lines, key=value pairs and JSON alike, and those
the original sourcetype's add-on defines (see [Fields of the Original Sourcetype](#fields-of-the-original-sourcetype)).
Searching an IP address, a hostname or an ID works the same way: the words go after `tx`,
whether they are values or template text. A wildcard inside a word and `TERM()` of part of a
longer term match as on the original lines outside `NOT`; [Words Under `NOT`](#words-under-not)
covers them under `NOT`.

**Classic dashboards.** Panels of a classic dashboard in this app keep their SPL. Panels in other
apps put the `tx` macro in their SPL, as Dashboard Studio panels do. What the hook does:

- **Where.** Splunk loads `appserver/static/dashboard.js` on every classic (Simple XML) dashboard
  of this app. The file runs the hook on each of them except Overview and Health, which read the compact
  form. A copy of the file in another app routes every classic panel search of that app, panels
  over raw events included.
- **Which requests.** The hook registers one jQuery prefilter, beside any other the page registers,
  and sets no global jQuery settings. A jQuery request whose method is POST and whose address ends
  in `/search/jobs` or `/search/v2/jobs` goes to the app's `/tenx-search` endpoint at the same base
  address. A request whose search calls `tx` goes to Splunk unchanged. Requests with other methods
  or addresses, and requests made outside jQuery, are left as they are. The hook then starts the
  page's search managers again, so a search started before it loaded goes the same way.
- **What `/tenx-search` runs.** It creates the job as the user, with the request's parameters. A
  search that names a compact sourcetype or source runs rewritten to expand compact events. A
  search that names neither runs as typed once a `tstats` count finds no compact events in the
  indexes it reads. Any other search runs as typed.
- **What it refuses.** The panel shows a message, and no job runs, for a search that reads compact
  events and cannot be rewritten, one whose `tstats` count finds compact events while it names no
  compact sourcetype, one that names the original sourcetype of compact events, and one whose
  template lookup did not finish. A search the endpoint cannot parse is refused too, compact
  events or not, because without the parse it cannot tell what the search reads; when splunkd
  itself refused the search, the panel shows splunkd's message.

**Rules.**

- Schedule alerts and detections on the **Alerts** page. The compiler reads the search when it is
  saved, flags for review the shapes that scan wider or depend on the expanded text (`NOT`, no
  keyword, a field condition), and stores native SPL that the scheduler runs as it is (see
  [Save-time alert compilation](https://github.com/log-10x/splunk-app/blob/main/SAVE_TIME_ALERTS.md)).
- Time modifiers (`earliest=`, `latest=`) go before `tx`. After it they would match no
  event, so the search stops with a message saying so.
- A search word after `tx` with a comma outside quotes, such as `4625,` in `4625, 4624`, is
  matched literally by Splunk, so the search stops with a message. Remove the comma, or put the
  text in quotes. The commas of an `IN (...)` list do not stop it.
- The index, the compact sourcetype, host and the forwarder's indexed fields narrow what is read when
  they come before `tx`. After it they filter the expanded events, which gives the same
  result more slowly.
- The sourcetype before `tx` is the compact sourcetype (`sourcetype=tenx_encoded`); each event's
  original sourcetype is in the field `tenx_sourcetype`, and `tx` gives it to each event as
  `sourcetype`. To search by the original sourcetype, write `tenx_sourcetype=<sourcetype>` before
  `tx`, or `sourcetype=<sourcetype>` after it. A search that names the original sourcetype before
  `tx` stops with a message saying so. Splunk shows the first 256 characters of that message, which says
  first what to write; it is whole when it names one sourcetype of up to 21 characters.
- `tx` inside another subsearch (`append`, `join`) or wrapped in another macro cannot read
  its own words. It then expands every compact event in range and applies the words after,
  with a warning: the same result, more slowly. A search that holds more than one `tx`
  does the same for each of them. Inside another subsearch, and in a search that holds more than
  one `tx`, a wildcard inside a word (`Se*Privilege`) and `TERM()` of part of a longer term
  match as after a pipe, so they can return more events than the same search on the original lines.
- A compact event is one record the forwarder sent: a stack trace the forwarder joined into one
  record is one event, a count counts events, and words joined with AND can match on different lines
  of one event.

When `tx` stops a search, the search fails with a message; see
[When `tx` Stops a Search](#when-tx-stops-a-search) for where the message shows.

**The `tx` and `tenxsearch` commands.** `| tx index=myindex sourcetype=tenx_encoded error`
and `| tenxsearch searchstring="..."` run a rewritten search and write every event out
through Python, which is several times slower than the macro. They are kept so saved
searches written with them keep working. The search they run must name the compact sourcetype,
`sourcetype=tenx_encoded`. Without it the command stops and says so.

**Search behavior.**

- Without `tx`, a keyword search over compact data returns only the events where the
  word is a value, and a search with no keywords returns compact `~hash,...` rows. Keep
  compact indexes out of default index sets and name them in searches.
- A new template becomes searchable by its words in three steps: the next Consume KV run, every
  five minutes, stores it in the dictionary; in a distributed deployment the next knowledge bundle
  carries it to the indexers, about a minute later; from then on a word of its text selects its
  events. Until it is stored, its events stay compact, with `tenx_expand_refused` set to
  `no-template`. The Consume KV run that stores it starts Recompile Compiled Alerts, and compiled
  alerts find its events from their first run after that recompile and the knowledge bundle. When
  that start fails, the next scheduled recompile, within 15 minutes, takes the template.
- A compiled alert whose time range is at most its schedule interval can run before a new
  template is stored, and miss that template's events in its range.
- While the KV store is loaded again after it was emptied or restored, `tx` keeps expanding events,
  and a word of a template not yet stored selects its events once the load stores it; the Health
  page shows the load.

### Search Cost on Compact Events

What a search costs on compact events depends on the source's setup and on whether the search reads
the original text:

1. [Sources with a field profile](#sources-with-a-field-profile-searched-as-typed): detections, data
   models, field searches and `stats` written as on the raw events, without `tx`.
2. [Free-text search through `tx`](#free-text-search-through-tx-on-any-source), on any source: a
   keyword, a phrase, or a search that reads the event text.
3. [Field and tag searches through `tx` on a source without a field profile](#field-and-tag-searches-through-tx-on-a-source-without-a-field-profile),
   which expand every compact event in range.

#### Sources with a Field Profile, Searched as Typed

These searches run without `tx` and expand nothing:

- On a source whose Receiver writes its add-on's fields into each compact event (the source's field
  profile) and whose compact events are indexed under their original sourcetype (see
  [Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)), a
  search written as on the raw events, without `tx`, that reads only the profile's fields: tags, event
  types, field comparisons, `stats`, and the CIM data models and their accelerations, through `tstats`
  or a `datamodel` search. [How Each Source Is Searched](#how-each-source-is-searched) gives the
  results against raw.
- On any compact event, with a profile or without one, `tstats` and counts by index, host, source or
  `tenx_sourcetype`, such as `| tstats count where index=<index> by host`. On the heavy-forwarder and
  Universal Forwarder file routes, a count per pattern, `| tstats count where index=<index> by tenx_pattern`
  (see [Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder)).

Such a search reads the compact events as indexed and reads nothing from the template store.

#### Free-Text Search Through `tx`, on Any Source

A keyword search, a search that reads the event text (such as a notable event's drilldown, a
contributing-events search or a correlation search on words of the raw event), a field outside the
source's profile, and any search over a source without a field profile take `tx` in front of their
terms; without it they read the compact text. `tx` expands the compact events its prefilter selects:
a word selects the events that carry it as a value and the events of the templates that carry it. Its
cost is a part per search, the subsearches of [What `tx` Runs](#what-tx-runs), plus a part per
selected event, so a rare word costs little more than the fixed part and a common word expands many
events.

**Compiled alerts.** An alert saved on the **Alerts** page runs as native SPL: a prefilter of the
template hashes that carried its words when it was compiled, then `tenx-inflate`, with no Python at
run time (see [Save-time alert compilation](https://github.com/log-10x/splunk-app/blob/main/SAVE_TIME_ALERTS.md)).
Recompile Compiled Alerts compiles it again after a Consume KV run that stores a new template, at a
run every 15 minutes when a template or another input of the compile changed, and at least once a
day. The compiler reads a field name that contains a dot as a search term, so
`kubernetes.container_name=cart` compiles with a prefilter of the templates that carry `cart`.

#### Field and Tag Searches Through `tx` on a Source Without a Field Profile

On a source without a field profile, whose compact events are indexed as `tenx_encoded`, a field
comparison, a tag or a `stats` through `tx` selects every compact event in range (see
[How `tx` Chooses the Events to Expand](#how-tx-chooses-the-events-to-expand)), where Splunk reads only
the raw events that hold the index terms of the comparison. A compiled alert with a field condition
and no keyword has no prefilter either: each run expands every compact event of its sourcetype in
range, and the Alerts page flags it for review when it is saved. A field profile on the Receiver, with
the compact events indexed under their original sourcetype, is the setup under which the same searches
run as typed, without `tx`.

A click on an Overview row of a source indexed as `tenx_encoded` opens such a search,
``index=<index> sourcetype::<sourcetype> `tx` ``, over the 15 minutes up to that source's newest event
in the page's range. A row of a source indexed under its original sourcetype opens the same window as
typed, without `tx`.

`field_narrowing` in `tenx_config.conf` sets whether a field comparison narrows the events `tx`
selects; it is `false` as shipped. With `splunk`, the compact events must hold the index terms Splunk
requires of raw events for the comparison; with `true`, the value is read as a word.

#### What `tx` Runs

`tx` is a macro (`default/macros.conf`). For each search it runs four steps:

1. **Prefilter.** A subsearch runs `tenxprefilter` (`bin/tenx_prefilter.py`) once. The command reads
   the search's text from its job over REST, parses the words after `tx`, and finds the templates
   that carry each word. In a search by admin or sc_admin, the answer for a word comes from the
   `tenx_dict_cache` collection, completed with the template records stored in the hours since it was
   kept. One search reads every template record (`| inputlookup tenx-dml-lookup`) for a word with no
   kept answer, once a day, and for every word in a search by another role, which cannot read that
   collection. The
   command returns a search term that selects the compact events holding each word as a value or
   through the hash of a template that carries it. The terms written before `tx` apply as written.
2. **Lookup.** For each selected event, `tenx-inflate` splits the compact text into the template hash
   and the values and looks the hash up in `tenx-dml-lookup`, the template collection, which Splunk
   copies to the indexers with the knowledge bundle.
3. **Rebuild.** The same macro joins the template's text and the values (`mvzip`) and renders the
   timestamp in UTC.
4. **Field replay.** `tenx-replay` runs the original sourcetype's search-time rules on the expanded
   text: extractions, aliases, calculated fields, lookups, event types and tags. When the search
   transforms its events, the replay plan the prefilter stored on the job, read back by
   `tenxjobfield`, limits the rules to those that produce the fields the search reads (see
   [Field Replay](#field-replay)). `extract` follows, then a `search` with the words written after
   `tx`.

Besides `tenxprefilter`, each `tx` search runs `tenxjobfield` in two subsearches, which read back
what the prefilter stored on the job.

### How `tx` Chooses the Events to Expand

The subsearch of `tx` runs `tenxprefilter` once per search. The command reads the search's own text,
takes the words after `tx`, finds which templates carry each word, and selects the compact events
that carry each word as a value or through their template. Templates are read from the KV store the
expansion uses. A word a rendered timestamp could print, a word with a character outside a-z and
0-9, and a word carried by more than 5,000 templates select nothing on their own, and a `NOT`, a
field comparison, or an `OR` with any of these selects every event in range. A run of digits
narrows unless a stored template's timestamp could print it (a year, two digits of a time, a
fraction of that length). The search after `tx` then applies the full terms, so the selection may
be wider than the result, never narrower. A `tx` word search reads the template store. The answer for each word is kept in the `tenx_dict_cache`
collection, which only admin and sc_admin read and write: their searches keep the answers of their
words, and the "Keep Template Answers" search, which ships unscheduled, keeps those of the words any
role searched in the last 7 days every 15 minutes once it is scheduled. Each answer is kept under the SHA-256 hash of its word. The list of words
searched in the last 7 days, which that search reads from `_audit`, is kept in the `tenx_dict_warm`
collection, which only admin and sc_admin read. A search by admin or sc_admin for a word with a kept
answer reads only the templates stored in the hours since; a search by another role reads every
template. Every template is read again once a day, after the app is installed or upgraded, and after
the template load is run from the start of the index.

### Words Under `NOT`

Outside `NOT`, a wildcard inside a word (`Se*Privilege`) and `TERM()` of part of a longer term
(`TERM(10.2.236.94)` inside `client_ip=10.2.236.94`) match as on the original lines. Under `NOT`
through the `tx` macro, these two kinds of word can return fewer events than on the original
lines. Under `NOT` in `| tx`, the same words give the exact opposite of the word, which can be more
events than Splunk's own `NOT` returns on the original lines. `TERM()` of text that contains a
major breaker, outside `NOT`, and `NOT CASE()` return every event they return on the original
lines and can return more. Under `NOT` through the macro, such a `TERM()` can return fewer.

### Basic Expansion

Search compact events and expand them:

```spl
index=myindex sourcetype=tenx_encoded
| `tenx-inflate`
```

### Debugging Expansion

Keep intermediate fields to troubleshoot issues:

```spl
index=myindex sourcetype=tenx_encoded
| `tenx-inflate-debug`
| table tenx_hash, tenx_var_0, tenx_vars, tenx_log_parts, _raw
```

### Filtering Before Expansion

Apply filters on compact data before expanding (more efficient):

```spl
index=myindex sourcetype=tenx_encoded tenx_hash="abc123*"
| `tenx-inflate`
```

### Search After Expansion

Search for specific content after expansion:

```spl
index=myindex sourcetype=tenx_encoded
| `tenx-inflate`
| search "error" OR "exception"
```

### View Template Definitions

Check what templates are in the KV store:

```spl
| inputlookup tenx-dml-lookup
| table _key, pattern, timestamp_format
```

### Verify Compact Event Extraction

Check that field extraction is working:

```spl
index=myindex sourcetype=tenx_encoded
| head 10
| table _raw, tenx_hash, tenx_var_0, tenx_vars
```

---

## Fluent Bit Beside the Receiver

Fluent Bit runs as two processes beside the Receiver, each in its own container with its own buffer
folder: the first reads the logs and hands each record to the Receiver, and the second takes the
Receiver's events back and sends them to Splunk's HTTP Event Collector (HEC). The Receiver and the
second process share the first one's network:

```sh
docker run -d --name tenx-fluentbit-in --network <network> \
  -v <fluent-bit-in.conf>:/fluent-bit/etc/fluent-bit.conf:ro \
  -v <tenx-parsers.conf>:/fluent-bit/etc/tenx-parsers.conf:ro -v <log folder>:/logs fluent/fluent-bit:5.1.5
docker run -d --name tenx-receiver --network container:tenx-fluentbit-in log10x/edge-10x:1.1.184 \
  @run/input/forwarder/fluentbit @apps/receiver receiverOptimize true varMaxRecurIndexes 0 \
  timestampZone UTC timestampMaxPerObject 1 groupJoinLines false @run/fields/<field profile>.yaml
docker run -d --name tenx-fluentbit-back --network container:tenx-fluentbit-in --env-file <env file> \
  -v <fluent-bit-back.conf>:/fluent-bit/etc/fluent-bit.conf:ro -v <log folder>:/logs fluent/fluent-bit:5.1.5
```

The last argument names the source's field profile, such as `@run/fields/windows-security-xml.yaml`;
one Receiver takes one profile, so each source of another profile runs this set of three containers
of its own. `groupJoinLines false` keeps each forwarder record one Splunk event; without it, the
Receiver joins a record that reads as a continuation line, such as a line of a stack trace, to the
event before it.
`<network>` is a Docker network from which the HEC is reachable. The env file sets
`HEC_TOKEN=<HEC token>`, for a token that may write to `tenx_dml` and the compact index. The Receiver
and the second process run in the first one's network, so restart them after each restart of the
first. With `Retry_Limit False`, Fluent Bit keeps the records it reads in the meantime and sends them
when the Receiver is back.

The first process, `fluent-bit-in.conf`, with one `tail` input per log file:

```
[SERVICE]
    storage.path      /logs/flb-storage
    Parsers_File      /fluent-bit/etc/tenx-parsers.conf

[INPUT]
    Name              tail
    Path              /logs/<log file>
    DB                /logs/<log file>.db
    Tag               src.app
    Read_from_Head    true
    storage.type      filesystem
    Buffer_Chunk_Size 64k
    Buffer_Max_Size   2M
    multiline.parser  <parser of the source>

[OUTPUT]
    Name              forward
    Match             src.*
    Host              127.0.0.1
    Port              24224
    Retry_Limit       False
```

The parsers file, `tenx-parsers.conf`, holds a multiline parser for each source whose events span
several lines: `win_xml` for Windows Security and Sysmon events in rendered XML, which starts a record
at `<Event`, and `win_classic` for Windows Security events as classic text, which starts a record at
the line that holds only the date and time, in the form `MM/DD/YYYY hh:mm:ss AM`. A source of one event
per line, such as Kubernetes JSON logs, takes no `multiline.parser` line.

```
[MULTILINE_PARSER]
    name          win_xml
    type          regex
    flush_timeout 30000
    rule          "start_state"  "/^<Event/"       "cont"
    rule          "cont"         "/^(?!<Event)/"   "cont"

[MULTILINE_PARSER]
    name          win_classic
    type          regex
    flush_timeout 30000
    rule          "start_state"  "/^\d{2}\/\d{2}\/\d{4} \d{1,2}:\d{2}:\d{2} [AP]M$/"       "cont"
    rule          "cont"         "/^(?!\d{2}\/\d{2}\/\d{4} \d{1,2}:\d{2}:\d{2} [AP]M$)/"   "cont"
```

The second process, `fluent-bit-back.conf`: the template records go to `tenx_dml`, and each source's
compact events to the compact index with the host and source of its raw events.

```
[SERVICE]
    storage.path      /logs/flb-storage-back
    HTTP_Port         2021

[INPUT]
    Name              forward
    Listen            0.0.0.0
    Port              24225
    Tag_Prefix        tenx.
    storage.type      filesystem

[OUTPUT]
    Name              splunk
    Match             tenx.tenx-template
    Host              <HEC host>
    Port              8088
    Splunk_Token      ${HEC_TOKEN}
    TLS               On
    TLS.Verify        Off
    event_index       tenx_dml
    event_source      fluent-bit-tenx
    event_sourcetype  tenx_dml_raw_json
    Retry_Limit       False

[FILTER]
    Name              modify
    Match             tenx.src.app
    Add               tenx_sourcetype <original sourcetype>
    Add               host <host of the raw events>

[OUTPUT]
    Name              splunk
    Match             tenx.src.app
    Host              <HEC host>
    Port              8088
    Splunk_Token      ${HEC_TOKEN}
    TLS               On
    TLS.Verify        Off
    event_index       <compact index>
    event_sourcetype  tenx_encoded
    event_host        $host
    event_source      <source of the raw events>
    event_key         $log
    event_field       tenx_sourcetype $tenx_sourcetype
    Retry_Limit       False
```

The `modify` filter gives each record the sourcetype and host its raw events have, and
`event_field tenx_sourcetype $tenx_sourcetype` sends the sourcetype as an indexed field, which `tx`
reads and [Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)
uses. `event_host` and `event_source` give each compact event the host and source of its raw event,
which the add-ons read, such as the Windows add-on's `XmlWinEventLog:Security` source. Where the
records carry each event's own host and source as the keys `host` and `source`, `event_host $host`
and `event_source $source` send those, and the `modify` filter needs no `host` line.

A file that a Windows event collector writes holds the events of many hosts. To give each compact
event the host of its own event, add a `parser` filter to the first process that reads the host from
the `<Computer>` element into the key `host`, and leave the `host` line out of the `modify` filter;
`event_host $host` then sends it. In `fluent-bit-in.conf`:

```
[FILTER]
    Name              parser
    Match             src.*
    Key_Name          log
    Parser            win_computer
    Reserve_Data      On
    Preserve_Key      On
```

and in `tenx-parsers.conf`:

```
[PARSER]
    Name              win_computer
    Format            regex
    Regex             <Computer>(?<host>[^<]+)</Computer>
```

`TLS.Verify Off` is for
an HTTP Event Collector with Splunk's default self-signed certificate; an HTTP Event Collector with a
certificate from a trusted authority takes `TLS.Verify On`.

Every `rewrite_tag` filter takes `Emitter_Storage.type filesystem` and
`Emitter_Mem_Buf_Limit 0`. Leave these unset: `storage.pause_on_chunks_overlimit`, `rate_gate`, and
memory storage with `Mem_Buf_Limit`, on a `tail` input; `Mem_Buf_Limit` and any pause option on the
second process's `forward` input; `storage.total_limit_size` on any output.
Each setting avoids a way Fluent Bit 5.1.5 loses or holds back records: a paused `tail` input drops
a multi-line event it completes while paused, a size limit on an output drops its oldest chunks, a
`rewrite_tag` filter whose emitter is full passes records on under their original tag, and in one
process the events coming back from the Receiver wait behind the backlog of the logs being read.
Fluent Bit's Splunk output has no indexer acknowledgement, so when the HEC answers 503, a chunk
Fluent Bit sends again can be indexed twice, as on any Fluent Bit path to HEC, raw events included.

While Fluent Bit takes the Receiver's events slower than they come, the Receiver logs the WARN line
`forward output buffer full (the destination takes events slower than they come): events wait until
it takes them`: the events wait, the Receiver reads more slowly, and Fluent Bit keeps the records it
has read. An ERROR line `forward output: an event was not written`, `forward output closed with
events not written` or `forward output closed with events not delivered` names events the Receiver
did not hand back to Fluent Bit, which are lost. The HEC token is read by the second Fluent Bit
process only, and does not reach the Receiver or its log.

### Running the Receiver

How the Receiver, Fluent Bit and the app behave when one part stops or slows:

- **The Receiver restarts.** Fluent Bit keeps the records it reads on disk
  (`storage.type filesystem`) and, with `Retry_Limit False`, sends them when the Receiver is back.
  Each start sends again the template records of the templates its events use, counted by Splunk
  like other data (see [Measured Licence Bytes](#measured-licence-bytes)).
  The Receiver and the second Fluent Bit process run in the first process's network, so restart
  them after each restart of the first.
- **The destination takes events slower than they come.** The Receiver logs the WARN line
  `forward output buffer full`; events wait, and the Receiver reads more slowly.
- **Events the Receiver did not hand back.** The ERROR lines `forward output: an event was not
  written`, `forward output closed with events not written` and `forward output closed with events
  not delivered` name them. Alert on these lines in the Receiver's log.
- **An indexer restarts.** Beside a heavy forwarder with indexer acknowledgement on its output
  (`useACK = true`), an indexer restart loses no compact event (see
  [Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder)).
- **The template store loads again.** While the KV store is loaded again after it was emptied or
  restored, `tx` keeps expanding events, and the Health page shows the load.
- **Consume KV stops.** `tx` warns when Consume KV failed, is still loading, or has not run for
  fifteen minutes.

## Fields of the Original Sourcetype

`tx` applies to an expanded event search-time rules of its original sourcetype, as its add-on
defines them: field extractions, aliases, calculated fields, lookups, event types and tags.

```spl
index=wineventlog `tx` tag=authentication action=failure
index=wineventlog `tx` EventCode=4625 | stats count by user
```

With the events indexed under their original sourcetype, as
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)
describes, the same two searches run without `tx`.

### Sources and Routes

How the original sourcetype, the attached fields and the event time reach a compact event, by route:

| Route | Where the Receiver runs | How `tenx_sourcetype` and the attached fields arrive | `_time` of a compact event |
|---|---|---|---|
| Fluent Bit or Fluentd to the HTTP Event Collector ([Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver)) | Beside the forwarder; with Fluent Bit, in its network | As HEC indexed fields: with Fluent Bit, the `splunk` output's `event_field` and the event's `fields` | The first timestamp in the original line, or the time Splunk indexed it when the line has none |
| Heavy forwarder file destination ([Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder)) | On the heavy forwarder's host | `[tenx-record-unwrap]` on the heavy forwarder, from each line | The time the heavy forwarder gave the raw event, marked `tenx_time=sender` |
| Universal Forwarder relay lines ([Universal Forwarder Relay Lines](#universal-forwarder-relay-lines)) | Beside Fluent Bit, which writes the files a Universal Forwarder reads | `[tenx-relay-line]` and `[tenx-record-unwrap]` on the indexer or heavy forwarder that parses them | The line's time, marked `tenx_time=sender` |

The add-ons the shipped profiles were checked with, and the CIM data models that read their compact
events under the original sourcetype:

| Source | Add-on | CIM data models |
|---|---|---|
| Windows Security, rendered XML (`XmlWinEventLog`) | Splunk Add-on for Microsoft Windows 12.0.0 | Authentication, Change, Endpoint (Processes) |
| Windows Security, classic text (`WinEventLog:Security`) | Splunk Add-on for Microsoft Windows 12.0.0 | Authentication, Change, Endpoint (Processes) |
| Sysmon (`XmlWinEventLog`) | Splunk Add-on for Sysmon 5.0.1 | Endpoint (Processes) |

The data models read compact events accelerated or not, and through `tstats`, once the four steps of
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype) are
done. [How Each Source Is Searched](#how-each-source-is-searched) gives the results against raw.

The app's `props.conf` gives compact events of four sources the fields the add-ons read from event
text, from the fields the Receiver attaches, and gives compact events of every source the field
`tenx_hint`. The `[props]` object is exported to every app (`metadata/default.meta`), and the
stanzas are keyed on `source::`, so every event of these sources reaches them, raw events included;
the `source::...` stanza reaches every event of every source. Search-time extractions run in ASCII
order of their class names. What each setting does to a raw event's fields, in the order Splunk
applies them (extractions, then aliases, then calculated fields):

| Stanza | Setting | On a raw event |
|---|---|---|
| `source::XmlWinEventLog:Security` | `FIELDALIAS-tenx_dest = Computer ASNEW dest` | Runs after every extraction, the Windows add-on's included. Sets `dest` to `Computer` only when `dest` has no value; a `dest` the add-on set is left as it is |
| `source::WinEventLog:Security` | `REPORT-00tenx_src_nt_domain` | Adds nothing to a raw event. The class runs four extractions into `src_nt_domain`, in this order: from `Caller_Domain`, from `Client_Domain`, from the first line of `Account_Domain` (each a copy of the transform of the same step in Splunk Add-on for Microsoft Windows 12.0.0, `Caller_Domain_as_src_nt_domain`, `Client_Domain_as_src_nt_domain` and `Account_Domain_as_src_nt_domain`, none matching a value of `-`), then from `Subject_Security_ID` up to its first backslash. The class name sorts before Splunk's `REPORT-MESSAGE` and the add-on's `REPORT-0MESSAGE` and `REPORT-subject_fields`, the extractions that give a raw event these four fields, so a raw event does not have them yet when this class runs. A compact event carries them as indexed fields, and there these steps run ahead of the add-on's `REPORT-src_nt_domain_for_windows_security` |
| `source::WinEventLog:Security` | `REPORT-00tenx_src_subject_security_id` | Adds nothing to a raw event. The class adds the field `src_subject_security_id`, the part of `Subject_Security_ID` up to its first backslash, to an event that carries `Subject_Security_ID` as an indexed field, as a compact event does. The class name sorts before the add-on's `REPORT-subject_fields`, which gives a raw event that field |
| `source::WinEventLog:Security` | `FIELDALIAS-tenx_dest = ComputerName ASNEW dest` | Runs after every extraction. Sets `dest` to `ComputerName` only when `dest` has no value; the add-on sets `dest` from `ComputerName` with an extraction, which this leaves as it is |
| `source::WinEventLog:Security` | `EVAL-vendor_privilege` | Returns the event's own `vendor_privilege` when the event has no `tenx_sourcetype`, as a raw event has none; only an event with `tenx_sourcetype` gets the rewritten value |
| `source::stream:*` | `FIELDALIAS-tenx_src_dest = src_ip ASNEW src dest_ip ASNEW dest` | Runs after every extraction. Sets `src` to `src_ip` and `dest` to `dest_ip`, each only when that field has no value |
| `source::XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | `EVAL-MD5`, `EVAL-SHA1`, `EVAL-SHA256`, `EVAL-IMPHASH` | Each returns the event's own value when the event has no `tenx_sourcetype`, as a raw event has none. On an event with `tenx_sourcetype` and no value of its own, each takes the first match of the Sysmon add-on's regex for that hash (`sysmon-md5`, `sysmon-sha1`, `sysmon-sha256`, `sysmon-imphash`, add-on 5.0.1) in the attached `Hashes`, else in `Hash` |
| `source::XmlWinEventLog:Microsoft-Windows-Sysmon/Operational` | `FIELDALIAS-tenx_eventtype = extracted_EventType ASNEW EventType` | Runs after every extraction. Splunk gives a search an indexed field `EventType` under the name `extracted_EventType` (Splunk Cloud Platform 10.8.0.2). Sets `EventType` only when it has no value; on a raw event the add-on's `sysmon-data` extraction sets it |
| `source::...` | `EVAL-tenx_hint` | Returns null on an event without `tenx_sourcetype`, so a raw event gets no `tenx_hint`. On an event with `tenx_sourcetype`, as a compact event has, returns the text ``compact event: add `tx` after the index and sourcetype to read and search the full text``. `tx` and the compiled searches remove the field from the events they expand |

Every transform these settings name is defined in this app's `transforms.conf`.

#### Fields the Add-on Reads from the XML Text

The Windows add-on 12.0.0 sets six fields of Windows Security XML events with extractions that read one
`<Data Name='...'>` element of the event text, some only on named event codes. A compact event does
not carry that text. The app's `[tenx_encoded]` stanza runs
`TRANSFORMS-tenx_fields = tenx-windows-xml-text-fields` while a compact event is parsed. On an event
with the source `XmlWinEventLog:Security`, the rule writes these fields as indexed fields from the
fields the Receiver attaches, on the events where the add-on's extraction matches the raw text:

| Field | From the attached field | Events |
|---|---|---|
| `dest_port` | `DestPort` | Every event that carries it |
| `src_ip` | `IpAddress`, unless it starts with `::1` or `127.0.0.1` | Every event that carries it |
| `dest` | `TargetDomainName` | 4798 |
| `dest`, `dest_ip` | `DestAddress` | 5156, 5157 |
| `src_ip` | `SourceAddress` | 5156, 5157 |
| `app` | `Application` | 5156, 5157 |
| `rule` | `FilterRTID` | 5156, 5157 |

The add-on's calculated fields `dest` and `dest_port` keep a value set before them except on event
5154, the alias above sets `dest` only where it has none, and the add-on's `app` lookups set `app` only
where it has none. A field whose source the Receiver does not attach is not written, and searched as
typed, such an event of 4798, 5156 or 5157 takes `dest` from `Computer` through the alias above, and one
of 5156 or 5157 takes `app` from the add-on's lookups.  Raw events are never indexed as
`tenx_encoded`, so the rule does not run on them. The class name sorts after
`00_tenx_unwrap` and before `tenx_type`, so the rule reads the source the unwrap sets on the file routes
and runs before the event takes its original sourcetype.

On a labelled event, the class `REPORT-000tenxl_win` gives these fields at search time from its pairs
(see [Labelled Compact Events](#labelled-compact-events)).

### Field Replay

`tx` holds the rules of every original sourcetype the app has recorded in the compact indexes, up
to `replay_max_sourcetypes` (tenx_config.conf), the busiest first. Where their rules would take more
commands than one Splunk search runs, or more characters than `replay_max_macro_chars` when it is
set, it holds the busiest sourcetypes, and a `tx` search over an index that holds one of the others
shows a warning naming it.

Each search runs only the rules it needs. When a search transforms its events (`stats`, `chart`,
`timechart`, `top`, `rare`, `table`, or `fields` naming the fields kept), `tx` applies only the
rules that produce the fields the search reads. In verbose mode, when the search returns events, and
when `tx` cannot tell which fields the search reads, it applies the rules of the original
sourcetypes recorded for the indexes the search names, event types and tags included, or every
rule when it names no index. It applies every rule when the search holds more than one `tx`, or
anything but search terms before `tx`.

A field comparison after `tx` reads every compact event in range. When the value is written in the
event (an event code, a user name), write it as a word too (`EventCode=4625 4625`): the same events,
read from those holding it. With the Windows add-on, a comparison on a Windows field does not narrow
the search, because the add-on computes or renames those fields; write the value as a word too, as
above.

To set it up:

1. Give every compact event the indexed field `tenx_sourcetype` with its original sourcetype: in
   the HEC event's `fields`, for example `"fields": {"tenx_sourcetype": "XmlWinEventLog"}`, or with
   `_meta = tenx_sourcetype::XmlWinEventLog` in the `inputs.conf` stanza that reads a compact file.
   With Fluent Bit as in [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver), the
   events the Receiver sends back arrive on the second process's `forward` input with
   `Tag_Prefix tenx.`; for each source, a `modify` filter there adds the field and the `splunk`
   output sends it as an indexed field:

   ```
   [FILTER]
       Name    modify
       Match   tenx.<tag of the source>
       Add     tenx_sourcetype XmlWinEventLog
       Add     host <host of the raw events>

   [OUTPUT]
       Name              splunk
       Match             tenx.<tag of the source>
       Host              <HEC host>
       Port              8088
       Splunk_Token      ${HEC_TOKEN}
       TLS               On
       TLS.Verify        Off
       event_index       <compact index>
       event_sourcetype  tenx_encoded
       event_host        $host
       event_source      XmlWinEventLog:Security
       event_key         $log
       event_field       tenx_sourcetype $tenx_sourcetype
       Retry_Limit       False
   ```

   The compact events must carry the source the add-on expects, as the raw events would: the
   Windows add-on selects Security events by the source `XmlWinEventLog:Security` and sets its CIM
   fields under that source, hence `event_source`. The AWS add-on sets its CloudTrail rules on the
   sourcetype `aws:cloudtrail`, so CloudTrail events need no particular source.

   `TLS.Verify Off` is for an HTTP Event Collector with Splunk's default self-signed certificate.
   Match each source's own tag, not `tenx.*`: the Receiver also sends its status record, tagged
   `tenx.tenx-stdout`, which an output matching `tenx.*` indexes as a compact event at every start.

   Windows Security events reach the Receiver as the rendered XML of each event, one event per
   record: the form the Windows add-on's `XmlWinEventLog` sourcetype reads. These steps read them
   from files of rendered XML with Fluent Bit's `tail` input and the `win_xml` multiline parser of
   [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver), which starts a record at
   `<Event`, in the parsers file named by `Parsers_File` in `[SERVICE]`. Set `storage.path` in
   `[SERVICE]` as well and
   `storage.type filesystem` on the input, so a record the parser completes while the input is paused
   waits on disk:

   ```
   [INPUT]
       Name              tail
       Path              <file of rendered Windows Security events>
       Tag               src.win
       Read_from_Head    true
       DB                <file where Fluent Bit records how far it has read>
       Buffer_Chunk_Size 64k
       Buffer_Max_Size   2M
       multiline.parser  win_xml
       storage.type      filesystem
   ```

   The `DB` file keeps Fluent Bit's place in each file it reads, so after a restart it reads on
   from there instead of from the start of the file.
2. Install the add-on of each original sourcetype on the search head, as for raw data.
3. Once compact events are indexed, run `| tenxreplay`, or wait for the **Rebuild Field Replay When
   New** saved search, which runs every five minutes. It writes the replay macros from the search head's own props for the
   original sourcetypes found in the compact indexes. **Rebuild Field Replay** rewrites them every
   hour. After an app upgrade that changes the field replay, the first scheduled run rebuilds it. Its output lists, per original sourcetype, the indexed fields kept on replayed events
   (`kept_indexed_fields`): those fields.conf declares with `INDEXED = true`, and those that `tstats`
   counts on that sourcetype's compact events among the names found on a sample of recent compact
   events, on the most recent event of each index, host, source and sourcetype, in the props rules,
   by an earlier count, and in the lexicons of the buckets that hold events of the last 7 days (of
   every bucket on the first rebuild). An indexed field that only events in older buckets carry is
   kept once fields.conf declares it or once `| tenxreplay full=true` reads the lexicons of every
   bucket. The output may also warn that some fields set
   when compact events are read take their names from the data and are not cleared on replayed
   events: names that a key=value or JSON extraction takes from the text cannot be listed in advance.

A compact event without `tenx_sourcetype` gets the fields Splunk extracts from its text.

Checked with Splunk Add-on for Microsoft Windows 12.0.0, Splunk Add-on for AWS 8.3.1 and the Fortinet FortiGate Add-on for Splunk 1.6.10 against the same events indexed raw; the results are in the [listing's checks](https://github.com/log-10x/splunk-app/blob/main/splunkbase/LISTING.md#checks-run-on-this-package).

With the Windows add-on's index-time XML profile (`XML_INDEXED_EXTRACTIONS_PIPELINE = typing`), raw
events also carry fields Splunk indexes from the XML. `tx` gives the add-on's search-time fields,
so three fields that depend on that indexing (`xmlns`, `vendor_privilege`, `privilege_id`) are not
on expanded events. Splunk computes `linecount` from the compact text it indexes, and an event the
Receiver sends has no `punct`, so on expanded events the two differ from the raw event's.

Index-time rules (index overrides, masks, `nullQueue` filters and index-time fields) and where they
apply to compact events are covered in [Where the Receiver Runs](#where-the-receiver-runs) and
[Index-Time Rules on Compact Events](#index-time-rules-on-compact-events).

Through `tx`, a field whose name holds `*`, such as the JSON key `"a*"`, has each value twice on an
event the sender passed whole; on a compact event it is as on the raw event.

For FortiGate, the sender sets `tenx_sourcetype` to `fortigate_traffic`, `fortigate_utm`,
`fortigate_event` or `fortigate_anomaly` by the line's `type=`.

### Event Time by Source

| Source | `_time` of a compact event |
|---|---|
| Windows Security, rendered XML | The event's `SystemTime` |
| Sysmon | The event's `UtcTime`, as the Sysmon add-on dates it |
| FortiGate | Without a syslog header before `date=`, the line's own date and time, from its two fields `date=` and `time=`: equal to the raw event's. With a syslog header before `date=` (`Aug 01 00:00:24 192.168.250.1 date=2016-08-01 time=00:00:24 ...`), the header's month, day and time, which carry no year: the Receiver gives the year in which it reads the line, and where the header differs from `time=`, the time is the header's |
| Any other line with a timestamp, without `tenx_time=sender` | The first timestamp the Receiver found in the line |
| A line whose timestamp is a time of day without a date | That time, on the date on which the Receiver read the line |
| An event marked `tenx_time=sender`: the heavy-forwarder route, relay lines, or an HEC sender that sets the field | The time the sender gave the event |
| A line without a timestamp | The time Splunk indexed it |

For AWS CloudTrail, the heavy-forwarder route gives each compact event the time the heavy forwarder
gave the raw event with its add-ons. Without `tenx_time=sender`, `_time` is the first timestamp in
the record, which in a CloudTrail record can be
`userIdentity.sessionContext.attributes.creationDate`, before `eventTime`.

A timestamp without a year takes its year from the time the event is processed, so a replayed or
backfilled file from an earlier year gets the wrong year. Splunk guesses the year for such lines
too, and the two guesses can differ. A time from the line applies when it falls between 2,000 days
before indexing and 2 days after, and an event outside that window takes the time its forwarder gave
it (see
[Event time on compact events](https://github.com/log-10x/splunk-app/blob/main/README.md#event-time-on-compact-events)).
The Receiver sends an event of 65,535 characters or more whole, without a template: it is licensed at its full size, and its `_time` is the time its sender gave it, whatever time its text carries (see [Events Sent as Text](#events-sent-as-text)).

## Which Searches Change When a Source Moves

`tenx_search_report.py`, in the app's `bin` folder, reads the saved searches, alerts and dashboards
of a search head and says, for each one, what moving the named sourcetypes or indexes to compact
events asks of it. It reads them over the management port, or from a copy of the search head's
`etc/apps` and `etc/users` folders. It changes nothing and starts no search: it reads saved searches
and views, and expands each search's macros with Splunk's search parser. It runs with Python 3.9 or
later, and reports the objects that the user it runs as can read.

```sh
TENX_SPLUNKD_TOKEN=<token> python3 tenx-for-splunk/bin/tenx_search_report.py \
  --splunkd https://<search head>:8089 --sourcetype XmlWinEventLog --index wineventlog \
  --csv report.csv
```

`--sourcetype` and `--index` name what moves, each as often as needed. Add `--tls-verify off`
for a management port with Splunk's default self-signed certificate, and `--app <app>` to report
one app. From files, `--dir` takes the place of `--splunkd`:

```sh
python3 tenx-for-splunk/bin/tenx_search_report.py --dir <copy of etc> \
  --sourcetype XmlWinEventLog --index wineventlog --csv report.csv
```

It prints one line per saved search, alert, dashboard panel, base search and dashboard input, with
its app, owner, kind, verdict and reason, then the number of each verdict. The CSV file adds each
search and, where a macro is needed, the search with the macro in place: index, host, source and
time terms before it, every other term after it.

| Verdict | Meaning |
|---|---|
| unchanged | Runs as written and returns what it returns on the raw events |
| needs tx | `tx` in front of its search terms |
| limit | A shape this README lists as behaving differently on compact events; the reason quotes it |
| not classified | A macro the tool cannot expand, `map`, `savedsearch`, a subsearch that writes search terms, a dashboard token without a default, or a shape not measured |
| not affected | Reads none of the moved data |
| runs as typed | With events indexed under their original sourcetype and `--attached-field` given: reads only fields listed as attached for each moved sourcetype it reads, and no word |
| check by hand | The same, except for a part the report does not read; the reason names it, and the CSV file gives the search with `tx` |

The search report reads the sourcetype compact events are indexed under from the props line in the
configuration it reads, or from `--indexed-as tenx_encoded` or `--indexed-as original`. Without that
line it reads them as indexed as `tenx_encoded`, as the app ships. Where the line is set for some
sources or hosts only, the report does not classify the searches that the two cases answer
differently. The rest of this paragraph covers events indexed as `tenx_encoded`. Searches of compact events need `tx`, except searches
that count by index, host and source. Data models and their accelerations read the original
sourcetype's fields. A compact event does not carry them, so data models do not count it. `tstats`
reads the indexed sourcetype, which on a compact event stays the compact one. A `tstats` search by or
on the original sourcetype therefore counts no compact events. The original sourcetype is in
`tenx_sourcetype`, for example `where (sourcetype=XmlWinEventLog OR tenx_sourcetype=XmlWinEventLog)`.
Compact events indexed under their original sourcetype, with the props line of
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype), carry
the attached fields and that sourcetype: the data models that [Sources and Routes](#sources-and-routes)
lists for their source count them, and [Search Cost on Compact Events](#search-cost-on-compact-events)
lists the searches that read them without `tx`.

In both cases the report gives `needs tx` to a search over the moved data whose search terms contain a
word, and to a search on fields other than index, host, source, sourcetype and time, with the search
rewritten. With events indexed under their original sourcetype, it leaves a data-model search not
classified, since which field profile the events came with is not in what it reads.

On events indexed under their original sourcetype, a search on fields the profile attaches runs as
typed and returns what raw returns (see [How Each Source Is Searched](#how-each-source-is-searched)).
Through `tx`, such a search reads every compact event in range. The report does not read the profiles;
it takes the attached fields from the person running it, each as `SOURCETYPE:FIELD`, the sourcetype
ending at the last colon, with `--attached-field` as often as needed or one per line in a file named
by `--attached-fields-file` (blank lines and lines starting with `#` are skipped). List a field only
if the Receiver attaches it to every compact event of that sourcetype; `host`, `source`, `_time`,
`tag`, `eventtype`, `punct`, `date_*` and other fields Splunk sets are refused.

```sh
python3 tenx-for-splunk/bin/tenx_search_report.py --dir <copy of etc> \
  --sourcetype XmlWinEventLog --index wineventlog --indexed-as original \
  --attached-field XmlWinEventLog:EventCode --attached-fields-file attached.txt --csv report.csv
```

With the list, a search that would take `needs tx` for its fields alone is read further. The report
gives it `runs as typed` when the search has no word, returns no events (it has a `stats`, `chart`,
`top` or `rare`, or a `table` or `fields` without `_raw`), reads only fields on the list for each
moved sourcetype it reads, and uses only `stats`, `chart`, `eventstats`, `top`, `rare`, `table`,
`fields`, `sort`, `where`, `eval`, `rename`, `search`, `head`, `tail`, `reverse` and `dedup`. A field it
reads that is not on the list keeps `needs tx`, and so does a sourcetype with no field on the list.
The report gives `check by hand`, with the reason, to a search that:

- reads `host`, `source`, `splunk_server`, `_time` or `_indextime`;
- reads the events' time or order: `timechart`, `bin`, `streamstats`, `latest()`, `first()` and the
  like anywhere, and `dedup`, `head`, `tail` or `reverse` before its first `stats`, `chart`, `top`
  or `rare`;
- uses any other command, or a subsearch;
- names fields by a wildcard, quotes or braces, or a sourcetype by a wildcard;
- names no moved sourcetype, where only `--index` names what moves;
- compares a field with `::`, or with a value that is not one word or number, such as
  `Keywords="Audit Failure"`, `EventCode=46*` or an IP address;
- reads a field that a props `EVAL-`, `FIELDALIAS-` or `LOOKUP-` setting computes at search time,
  on the sourcetype's stanza or on any `source::`, `host::` or `default` stanza, or a field of a
  sourcetype for which no props stanza was read, or when the props could not be read;
- is a dashboard search that takes tokens.

The list is read only when the events are indexed under their original sourcetype, from the props
line or `--indexed-as original`; otherwise the report says it did not use it.

## What to Install on Each Tier

In a distributed deployment, run `$SPLUNK_HOME/bin/slim partition tenx-for-splunk-<version>.tar.gz`
once, on a clean copy of the package. Its `_indexers` package holds the parsing settings and
schedules no search; it goes on the indexers and on heavy forwarders. The search heads take the
`_search_heads` package or the whole app. `slim` prints "Undefined setting" warnings for
settings it does not know, among them `python.required` and `INGEST_EVAL`, and each archive it
writes holds a folder with the package archive inside.

| Tier | What to install |
|---|---|
| Search heads (through the deployer for a search head cluster) | the `_search_heads` package or the whole app, and the add-ons of the original sourcetypes |
| Indexers (through the cluster manager's bundle) | the `_indexers` package and the add-ons |
| Heavy forwarders that parse the compact events | the `_indexers` package and the add-ons |
| Universal Forwarders | nothing of 10x |

The whole app also works on indexers and heavy forwarders, and its scheduled searches then run
there with nothing to do. Replacing the whole app with the `_indexers` package on the indexers, or
the reverse, takes one rolling restart; updating the whole app in place takes none. The template
collection reaches the indexers in the knowledge bundle, so `tx` needs nothing more on
them. A template stored by Consume KV reaches them with the next bundle, about a minute later;
until then its events come back compact, with `tenx_expand_refused` set to `no-template`. For about
a minute after the app is installed on a search head, its template lookup has not reached the
indexers yet: a `tx` search then reads no event and says so; retry in a minute.

Consume KV reads the template records from the `tenx_dml` index and writes them to the KV store
only. The `tx` macro and the search rewrite (the `| tx` and `| tenxsearch` commands, the dashboard
hook, compiled alerts) read the templates from the KV store.

### Receiver Beside a Heavy Forwarder

Where Universal Forwarders send to a heavy forwarder, the Receiver can run on the heavy forwarder's
host, and the Universal Forwarders stay as they are. The heavy forwarder parses the events with its
add-ons and writes the chosen sourcetypes to its ingest actions file destination, one JSON line per
event with its time, host, source, sourcetype and index. Fluent Bit reads those files, hands each
event to the Receiver, and writes what comes back to a folder of its own, again one JSON line per
event. The heavy forwarder reads that folder and sends the compact events to the indexers with its
own outputs, so the heavy forwarder's index-time rules apply before compaction, and no HTTP Event
Collector or token is needed. The steps are in the Log10x documentation:
[Receiver beside a heavy forwarder](https://doc.log10x.com/run/input/forwarder/splunkUF/#receiver-beside-a-heavy-forwarder).

The `_indexers` package holds the rule that reads those lines, `[tenx-record-unwrap]` in
`transforms.conf`. It gives each event back the host, source, index and time its line holds, sets
`tenx_sourcetype` to the original sourcetype, adds the line's `meta` text to its indexed fields, and
makes the compact text the event. `props.conf` runs it on the files under `/opt/tenx/compact/events/`.
For another folder, add a stanza for it to `local/props.conf` of the app on the heavy forwarder:

```
[source::<folder>/events/...]
TRANSFORMS-00_tenx_unwrap = tenx-relay-line, tenx-record-unwrap
```

The rule also indexes three keys the Receiver can add to a line: the pattern hash `tenx_pattern`
(`symbolMessageHashField tenx_pattern`), the pattern name `message_pattern` and the level
`severity_level`. A count per pattern then reads the index alone, as in
`| tstats count where index=<index> by tenx_pattern`. A `tenx_hash` key is not indexed, because the app
reads that field as the template id.

The pattern hash adds no indexing cost. To add the pattern name and level to compact events as well,
start the Receiver with `receiverOptimize true` and `symbolMessageHashField tenx_pattern`, and
set `outputEncodeField` as below. The name and level add indexing work per event.

```
outputEncodeField encoded=(true) ? encode("tenx_pattern","message_pattern","severity_level") : fullText("tenx_pattern")
```

Every compact event keeps the `_time` the heavy forwarder gave the raw event: the rule marks it
with the indexed field `tenx_time=sender`, and the app keeps the time of an event so marked, even
when its template has a timestamp slot. An HTTP Event Collector sender can set the same field. A
line the rule cannot read is indexed as it is, marked `tenx_unwrap=failed`. The route to the file
destination takes only events without `tenx_sourcetype`, so an event read back from the folder is
never routed again; route by sourcetype when a rule of the heavy forwarder's own sets the index
first.

In this arrangement the heavy forwarder parses the compact events: it takes the `_indexers` package
and the add-ons, and the indexers take only the indexes (`tenx_dml` and the compact indexes).

Measured on one host with Splunk Enterprise 10.6.2.5: an indexer with the app, and a second
instance as the heavy forwarder with the app's `_indexers` package, beside it the Receiver and
Fluent Bit 5.1.5, set up as above. The heavy forwarder carried three rules on each of two test
sourcetypes, `hfr_winxml` and `hfr_app`: a `SEDCMD` that masks IPv4 addresses, a `nullQueue` filter
and an index route. The same two files went through it forwarded raw in one arm and through the
Receiver in the other. Of 2,000 Windows Security XML events, the filter dropped the 100 events 4670,
the route sent 50 to a second index, and 110 carried an address. Of 1,000 Kubernetes JSON
application lines, each carrying an address, the filter dropped 150 and the route sent 247 to a
second index. Each arm indexed 1,900 Windows events and 850 application events, every event in the
same index in both arms, and through `tx` 1,900 of 1,900 and 850 of 850 compact events returned the
raw arm's text, with none left compact. The 2 addresses of the Windows set and the 19 of the
application set were in no compact event, attached field, template record, stored template, file of
the route or index lexicon; the attached `IpAddress` was `x.x.x.x` on the 110 events. The filtered
events reached neither arm nor the file destination, and their text was in no template record or
stored template. Host and source were equal to the raw arm's on every event. `_time` was equal to
the raw arm's on 1,900 of 1,900 Windows events; the application lines carry no time, and on 850 of
850 their `_time` was the file destination line's, marked `tenx_time=sender`. The run indexed and
stored 934 template records.

These limits apply to this arrangement:

- With indexer acknowledgement on the heavy forwarder's output (`useACK = true`), an indexer restart
  loses no compact event; a block whose acknowledgement is lost in the restart is sent again, and its
  events are indexed twice.
- A file of the folder deleted before the heavy forwarder has read it loses its events. The clean-up
  job in the documentation deletes only the files the heavy forwarder reports as finished reading.
- After the Receiver is stopped and started, Fluent Bit sends the records that waited on its retry
  schedule, whose wait between tries grows, so their compact events can arrive minutes after the
  Receiver is back.
- Fields a rule of the heavy forwarder's own writes with `WRITE_META` are not on the compact events.

### Universal Forwarder Relay Lines

Where a Universal Forwarder reads the Receiver's compact events from files, each line can carry the
fields the Receiver attaches and the event's time. Fluent Bit writes the file with `Format out_file`,
so a line is the record the Receiver returned, after its tag and time:

```
tenx.app.logs: [1794013200.448351000, {"event":"~...","meta":"user::\"bob\""}]
```

On the files under `/opt/tenx/compact/events/`, the instance that parses the events runs
`[tenx-relay-line]` and then `[tenx-record-unwrap]`. That instance is an indexer, or the heavy
forwarder the Universal Forwarder sends to. The event gets the line's time, marked `tenx_time=sender`,
and the record's `meta` text as indexed fields. The compact text becomes `_raw`, and Splunk counted
it alone. On Splunk Cloud Platform 10.8.0.2, 10,000 Windows Security XML events went as relay lines
to `/services/collector/raw` under these stanzas, so the indexer parsed them as it does for a
Universal Forwarder; `license_usage.log` counted 2,404,444 bytes with the attached fields in `meta`
(6,377,859 bytes of field text, which the test built in the `key::"value"` form of the line above,
with no Receiver in the run) and 2,404,444 without, the event text in each case, against 12,879,646 bytes for the same events raw. Through `tx`,
each arm returned the 10,000 events with the raw text less its line ends, time and host (see
[What Splunk Counts](#what-splunk-counts)). Files in another folder take the stanza shown above.

The record holds the compact text under `event`: Fluent Bit's tail input takes `Key event`, and the
Receiver `fluentbitInputMessageField event`. The Receiver writes the fields with `compactFieldsForm
text`, `compactFieldsKey meta` and `compactFieldsSeparator ::`. A `sourcetype` key in the record sets
`tenx_sourcetype`; without one, the event keeps the `tenx_sourcetype` of the monitor stanza's `_meta`.

Install the `_indexers` package on the parsing instance before Fluent Bit writes this format. Without
it, the whole line is indexed and counted against the licence, and nothing expands.

### Splunk Cloud Platform

On Splunk Cloud Platform, install the app as an uploaded app, and set the `props.conf` line of
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)
through the REST API as sc_admin, as its step 3 describes. Compact events in the labelled form were
checked on Splunk Cloud Platform 10.8.0.2, one node ([How Each Source Is Searched](#how-each-source-is-searched)).

## Getting Started

### Step 1: Configure the Receiver

Set up the Receiver and its forwarder as the [Splunk setup page](https://doc.log10x.com/apps/receiver/compact/splunk/)
of the Log10x documentation describes, so that they send:

1. **Templates** to a Splunk HTTP Event Collector (HEC) or file input with:
   - Sourcetype: `tenx_dml_raw_json`
   - Format: `{"templateHash":"<hash>", "template":"<pattern>"}`

2. **Compact events** with:
   - Sourcetype: `tenx_encoded`
   - Format: `~<hash>,<var0>,<var1>,...`

3. **Receiver settings** this app relies on: the arguments `receiverOptimize true`,
   `varMaxRecurIndexes 0`, `timestampZone UTC`, `timestampMaxPerObject 1` and `groupJoinLines false`. The [repository README](https://github.com/log-10x/splunk-app/blob/main/README.md#receiver-side-configuration)
   explains each one.

### Step 2: Verify Template Ingestion

After sending some test data, verify templates are being received:

```spl
index=tenx_dml sourcetype=tenx_dml_raw_json earliest=-15m
| head 10
```

### Step 3: Check KV Store Population

Wait five minutes for the "Consume KV" saved search to run, or run the
[backfill search](#loading-templates-indexed-earlier), then verify:

```spl
| inputlookup tenx-dml-lookup
| stats count
```

### Step 4: Test Expansion

Search for compact events and expand. An event `{"message":"10x engine connected to ..."}` is the
Receiver's status record, indexed once per start when the forwarder's output matches `tenx.*`;
match each source's own tag to keep it out:

```spl
index=my_compact_index sourcetype=tenx_encoded earliest=-15m
| head 100
| `tenx-inflate`
```

### Step 5: Validate Results

Compare expanded events to your original logs to ensure accuracy:

```spl
index=my_compact_index sourcetype=tenx_encoded earliest=-15m
| head 10
| `tenx-inflate-debug`
| table _raw, tenx_hash, tenx_ts_sec, tenx_ts_f
```

---

## Technical Reference

### Compact Event Format

```
~<hash>,<var0>,<var1>,<var2>,...
```

- `~`: Marks a compact event. A line without it is an event sent as its own text (see [Events Sent as Text](#events-sent-as-text))
- `<hash>`: Template hash identifier
- `<var0>`: First variable (typically epoch timestamp in milliseconds or nanoseconds)
- `<var1>...`: Additional variable values

### What Splunk Indexes for a Compact Event

Splunk indexes the compact event, the template hash and the event's variable values, with the
forwarder's metadata and any attached fields as indexed fields. `tx` and `tenx-inflate` rebuild the
original line from the stored template at search time. Through Fluent Bit, the original line is
the record Fluent Bit handed to the Receiver: its `tail` input ends each line at a line feed and
drops a carriage return just before it, and a multiline parser ends each record with a line feed,
so a Windows XML event read from a file with CR LF line ends comes back with LF line ends and a
final LF. A template that cannot rebuild its lines
exactly (a back-reference, more than one timestamp, or a stored text that does not give its
template hash) is detected when stored; its events stay compact and carry `tenx_expand_refused` naming the reason, so every
expanded line is the original line. Splunk computes `linecount` from the compact text it indexes, and
an event the Receiver sends has no `punct`, so on expanded events the two differ from the raw event's.
The template records that rebuild
the lines stay in the `tenx_dml` index; [Keeping History Readable](#keeping-history-readable) covers
how long to keep them.

### What Splunk Counts

Every event the Receiver puts in an index, and what Splunk's `license_usage.log` counts for it:

| Event | Written by | Index and sourcetype | Counted |
|---|---|---|---|
| Compact event, `~(<id>! <epoch> code\|value ...` or `~<hash>,<values>` | The Receiver, through the forwarder | The target index, `tenx_encoded` or the original sourcetype | Its compact text |
| Indexed fields sent with a compact event, such as `tenx_sourcetype`, as HTTP Event Collector indexed fields | The forwarder, with the compact event | The compact event's | No bytes |
| Fields in a relay line's `meta`, and `tenx_sourcetype` and `tenx_time` set at parsing | The instance that parses the relay line | The compact event's | No bytes |
| Template record, `{"templateHash":...,"template":...}` | The Receiver, once per template after each start | `tenx_dml`, `tenx_dml_raw_json` | Its whole text |
| Event sent as text | The Receiver, for an event it does not make compact (see [Events Sent as Text](#events-sent-as-text)) | As for a compact event | Its whole text |

The app itself writes no event into any index. The template store, the template records Consume KV did not
store, its load checkpoint, the `tx` word cache and the list of searched words it keeps current are
the KV store collections `tenx_dml`, `tenx_dml_refused`, `tenx_kv_state`, `tenx_dict_cache` and
`tenx_dict_warm`; the
replay macros and the compiled alerts are configuration. [Measured Licence Bytes](#measured-licence-bytes)
counts the compact events and the template records, both in full.

### Template Format

Templates use `$` as the variable separator:

```
$ INFO [main] MyService - User $ performed action $ at $
```

Special timestamp format:
```
$(<format>): Timestamp placeholder with Java SimpleDateFormat pattern
$(epoch): Special case for milliseconds since epoch
```

Examples:
- `$(yyyy-MM-dd'T'HH:mm:ss.SSS'Z')`: ISO 8601 format
- `$(epoch)`: Unix epoch milliseconds

### Expansion Macro Logic

The `tenx-inflate` macro performs these operations:

1. **Parse variables**: `eval` takes the text after the second comma of `_raw`, and `split` makes it
   a multivalue field, one value per variable, with empty values dropped. `makemv` splits the same
   way and makes Splunk compute the event types of every event the base search reads, so the macro
   splits in `eval` (`default/macros.conf`)

2. **Lookup template**: `lookup tenx-dml-lookup _key AS tenx_hash`
   - Retrieves template parts from KV store

3. **Split the timestamp**: the first ten digits of `tenx_var_0` are epoch seconds; the rest
   is the fraction, cut to the precision the template's format asks for.

4. **Reconstruct event**: Combines template parts with variables using `mvzip` and `mvappend`

5. **Format timestamp**: Replaces the `__TENX_TS__` placeholder with the time rendered in UTC by `strftime`

6. **Cleanup**: Removes intermediate `tenx_*` fields

### Field Extraction Regex

The `tenx-hash-vars-extraction` transform:

```regex
^~(?<tenx_hash>[^,]+)(?:,(?<tenx_var_0>[^,]+)(?:,(?<tenx_vars>.*))?)?
```

- `~`: The tilde that starts every compact event; a line sent as text gets none of these fields
- `(?<tenx_hash>[^,]+)`: Capture hash (everything up to first comma)
- `(?:,(?<tenx_var_0>[^,]+)...)?`: Optionally capture the first variable (timestamp), so `~<hash>` alone also matches
- `(?:,(?<tenx_vars>.*))?`: Optionally capture remaining variables

### Timestamp Format Conversion

The `tenx_dml_builder.py` script converts Java SimpleDateFormat to Splunk strftime:

| Java | Splunk | Description |
|------|--------|-------------|
| `yyyy` | `%Y` | 4-digit year |
| `yy` | `%y` | 2-digit year |
| `MMMM` | `%B` | Full month name |
| `MMM` | `%b` | Abbreviated month |
| `MM` | `%m` | 2-digit month |
| `dd` | `%d` | Day of month |
| `HH` | `%H` | Hour (24-hour) |
| `mm` | `%M` | Minute |
| `ss` | `%S` | Second |
| `SSS` | `%3Q` | Milliseconds |
| `Z` | `%z` | Timezone offset |

### API Endpoints Used

| Endpoint | Purpose |
|----------|---------|
| `/servicesNS/{owner}/{app}/storage/collections/data/{collection}/` | KV store operations |
| `/servicesNS/{owner}/{app}/storage/collections/data/{collection}/batch_save` | Write template records in batches |
| `/servicesNS/nobody/{app}/search/jobs/export` | Read the template records indexed since the checkpoint |
| `/servicesNS/nobody/{app}/saved/searches/Recompile%20Compiled%20Alerts/dispatch` | Start the recompile after a run that stored a new template |

### Certificate Checks on splunkd Calls

The app's Python code calls splunkd at the address Splunk gives each command, endpoint and alert
action. Each call follows the rules of Splunk's own Python client (`splunk.rest`) with the
certificate settings in the search head's `server.conf`, read from Splunk's merged configuration on
disk before the first call (`bin/tenx_tls.py`). A call to a loopback address (`127.0.0.1`,
`localhost`, `::1`) on splunkd's management port (`mgmtHostPort` in `web.conf`) is sent without a
certificate check, as `splunk.rest` sends it. For any other address, each setting of
`[pythonSslClientConfig]` replaces the same setting of `[sslConfig]` where it is set:

| `server.conf` | Certificate check on each call |
|---|---|
| `sslVerifyServerCert` false or unset | None |
| `sslVerifyServerCert = true`, with `sslRootCAPath` (or `caCertFile` in `caPath`) | The chain is checked against that CA file; a call that fails the check sends nothing |
| `sslVerifyServerCert = true`, with no CA file set | The chain is checked against the default CA store of Splunk's Python |

With the chain check on, `sslVerifyServerName = true` adds a check of the address against the
certificate: an IP address as written, a host name as its fully qualified name. A value in
`sslCommonNameToCheck` or `sslAltNameToCheck` requires the certificate's common name or one of its
alternative names to be listed there. When the merged configuration cannot be read, the app reads
the `server.conf` files under `$SPLUNK_HOME/etc` and turns a check on when any of them turns it on;
when no file can be read, it checks the chain and the host name against the default CA store.

---

## Troubleshooting

### Dashboard Shows "No Results Found"

#### Time Range in Your Own Dashboards

For an all-time panel, set `<earliest>1</earliest>` and leave `<latest>` empty. Splunk Web
reads `<earliest>0</earliest>` as no time constraint, not as epoch 0.

#### Dashboards Show Zero Events

**Problem**: the 10x dashboards report no events although compact events are indexed.

**Solution**: the dashboards find events through the `tenx-events` macro. Set it to the index
and sourcetype your compact events use; see [Pointing the Pages at Your Compact
Events](#pointing-the-pages-at-your-compact-events).

#### Subsearch Limitations

**Problem**: `appendpipe [| tstats ...]` and similar subsearch patterns fail silently in dashboard context.

**Solution**: pivot with `untable` instead of appending a subsearch:
```spl
| stats sum(enc) as enc, sum(inf) as inf
| eval Encoded=round(enc/1048576, 2), Original=round(inf/1048576, 2)
| fields Encoded, Original
| untable _row metric MB
```

#### tstats vs search Command

**Problem**: `tstats` works but `search` returns nothing.

**Explanation**:
- `tstats` searches tsidx (index metadata) - faster, always available
- `search` searches raw events - requires correct index/time range permissions

**Diagnostic approach**, one search at a time:
```spl
| tstats count where `tenx-events`
```
```spl
| eventcount summarize=false index=*
```
```spl
`tenx-events` | stats min(_time) as earliest, max(_time) as latest
| eval earliest=strftime(earliest, "%Y-%m-%d"), latest=strftime(latest, "%Y-%m-%d")
```

### Templates Not Appearing in KV Store

Templates indexed before the app was installed are loaded only by the
[backfill search](#loading-templates-indexed-earlier); run it once.

1. **Check saved search execution:**
   ```spl
   index=_internal sourcetype=scheduler savedsearch_name="Consume KV"
   | table _time, status, run_time
   ```

2. **Check alert action logs:**
   ```bash
   tail -f $SPLUNK_HOME/var/log/splunk/tenx_dml_to_kv.log
   ```

3. **Verify template format:**
   ```spl
   index=tenx_dml sourcetype=tenx_dml_raw_json
   | head 5
   | table templateHash, template
   ```

### A `tx` Search Returns No Results

- **The time range comes after `tx`.** Move `earliest=` and `latest=` before it; in the
  search bar the job stops with a message that says so.
- **The search goes through the REST export endpoint.** With `output_mode=csv`, and on Splunk
  10.4 and 10.6 with `json`, `/services/search/jobs/export` returns an empty body when the search
  stops; read the message with `output_mode=xml` or through `/services/search/jobs`.
- **The words belong to a template stored in the last few minutes.** Wait for the next
  Consume KV run, or store it at once with the search under
  [Loading Templates Indexed Earlier](#loading-templates-indexed-earlier).

### When `tx` Stops a Search

When `tx` stops a search, the search fails with a message. The search bar, dashboard panels
and Jobs show it; a REST job carries it (on Splunk 10.0 through 10.6 the job also ends FAILED), and a
oneshot job returns it. The REST export endpoint returns it with `output_mode=xml`; with `csv`, and
on Splunk 10.4 and 10.6 with `json`, it returns HTTP 200 and an empty body, as Splunk does for any
search that fails while running, so treat an empty export as a failure. A scheduled alert that stops
does not fire, and its job carries the message: on Splunk 9.4 the job ends DONE and the scheduler log
records the run as a success with no results; on 10.4 and 10.6 the job ends FAILED and `splunkd.log`
contains the message. Alerts scheduled from the **Alerts** page run as compiled native SPL, without
the `tx` macro.

### Expansion Returns Empty or Wrong Results

1. **Check KV store has entry for hash:**
   ```spl
   | inputlookup tenx-dml-lookup where _key="<your_hash>"
   ```

2. **Debug with the `tenx-inflate-debug` macro:**
   ```spl
   index=my_compact_index sourcetype=tenx_encoded tenx_hash="<your_hash>"
   | head 1
   | `tenx-inflate-debug`
   | table *
   ```

3. **Verify field extraction:**
   ```spl
   index=my_compact_index sourcetype=tenx_encoded
   | head 5
   | table _raw, tenx_hash, tenx_var_0, tenx_vars
   ```

### Timestamp Shows Wrong Value

1. **Check timestamp precision detection:**
   ```spl
   index=my_compact_index sourcetype=tenx_encoded
   | head 5
   | `tenx-inflate-debug`
   | table tenx_var_0, tenx_ts_sec, tenx_ts_f
   ```

2. **Verify template timestamp format:**
   ```spl
   | inputlookup tenx-dml-lookup
   | search timestamp_format!=""
   | table _key, timestamp_format
   ```

### Performance Issues

1. **Add index constraints:**
   ```spl
   index=myindex sourcetype=tenx_encoded earliest=-1h
   | `tenx-inflate`
   ```

2. **Filter before expansion:**
   ```spl
   index=myindex sourcetype=tenx_encoded tenx_hash="known_hash*"
   | `tenx-inflate`
   ```

3. **Check KV store size:**
   ```spl
   | inputlookup tenx-dml-lookup
   | stats count
   ```

---

## License

This app is released under the MIT License, see [LICENSE](LICENSE). The bundled libraries
keep their own licenses, see [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).

Compacting events requires the Log10x Receiver. The Receiver is priced per node, at the same
price for any volume, and runs on the built-in Free tier with no licence token on up to 10 nodes,
with no expiry. Prices and how nodes are counted are on
[log10x.com/pricing](https://www.log10x.com/pricing). The app in this directory is MIT-licensed
open source.

---

## Support

- Issues and feature requests: [GitHub Issues](https://github.com/log-10x/splunk-app/issues)
- Direct support: [support@log10x.com](mailto:support@log10x.com)
