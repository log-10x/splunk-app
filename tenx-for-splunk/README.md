# Log10x App

Search-time expansion of 10x compact log events, for Splunk Enterprise 9.4 through 10.6 and Splunk Cloud Platform (checked on 10.7). The package passes AppInspect's Splunk Cloud checks. 10x replaces repetitive patterns with compact template hashes, and this app expands them back at search time, so every event stays indexed and searchable.

Compact events and their template records come from the Receiver, the Log10x engine running beside a log forwarder such as Fluent Bit or Fluentd; [deploying the Receiver](https://doc.log10x.com/apps/receiver/deploy/) is described in the Log10x documentation.

In compact mode every event of a source reaches Splunk and is indexed. [Sources and Routes](#sources-and-routes) lists the security sources whose add-on fields and data models were checked against the same events indexed raw, and [Where the Receiver Runs](#where-the-receiver-runs) covers sources with index-time masks or filters.

## Table of Contents

- [Overview](#overview)
- [Architecture](#architecture)
- [Where the Receiver Runs](#where-the-receiver-runs)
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

### What is 10x?

10x compacts each event before Splunk indexes it, and this app expands it back at search time. Under ingest and activity-based pricing, Splunk counts the compact bytes. Under workload pricing, [Search Cost on Compact Events](#search-cost-on-compact-events) lists the searches that read compact events with no expansion, and the budget per service is a setting the operator makes in the Receiver's [rate regulator](https://doc.log10x.com/run/receive/rate/) (see [Splunk Pricing Types](https://github.com/log-10x/splunk-app/blob/main/README.md#splunk-pricing-types) in the repository README). The 10x Receiver sends each event as a compact event, the hash of its template and its variable values, and sends each template once as a template record:

1. **Templates**: the static text of a pattern, with placeholders for its variable values
2. **Compact events**: the template hash and the event's variable values

### What does the app do?

The app provides the infrastructure to:

1. **Receive** template definitions from the Receiver
2. **Store** parsed template data in a KV store for efficient lookup
3. **Expand** compact events back to their original form at search time
4. **Search** compact data by what the lines say: the `tx` macro in front of an ordinary search, and classic dashboards unchanged

### Reduction Example

**Original log event:**
```
2024-01-15T10:30:45.123Z INFO [main] com.example.Service - Processing request for user john_doe with transaction id TX-789012
```

**10x compact form:**
```
~abc123def,1705314645123,john_doe,TX-789012
```

**Template stored in KV store:**
```
$(yyyy-MM-dd'T'HH:mm:ss.SSS'Z') INFO [main] com.example.Service - Processing request for user $ with transaction id $
```

At search time, the `tenx-inflate` macro reconstructs the original event by combining the template with the variable values.

The Receiver sends each template once, the first time it sees it after it starts, an upgrade
included, and Splunk counts template records like any other data; the licence figures in the
[listing's checks](https://github.com/log-10x/splunk-app/blob/main/splunkbase/LISTING.md#checks-run-on-this-package)
include them. Compaction fits steady, high-volume sources, where the count of templates levels
off. On a small or highly varied source, where new templates keep arriving, the template records
take a larger share of what Splunk counts.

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
          +----------+----------+                                     |
          |                     |                                     |
          v                     v                                     |
+------------------+  +------------------+                            |
| KV Store         |  | tenx_dml_pure    |                            |
| (tenx_dml)       |  | (searchable)     |                            |
+------------------+  +------------------+                            |
          |                                                           |
          +---------------------------+-------------------------------+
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
| `tenx_dml_pure` | Searchable copy of each template (hash + stripped pattern text). Written with `collect` as sourcetype `stash` and source `tenx_dml_pure`, which Splunk does not count against the licence; copies an install already holds keep sourcetype `tenx_dml_pure` |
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
| `expand_unsafe` | string | Empty when the template can be expanded; otherwise the reason it cannot (`back-reference`, `multiple-timestamps`, `hash-conflict`), and the `tenx-inflate` macro leaves its events compact |
| `pattern_search` | string | Searchable text of the template: separators removed, line breaks as spaces |
| `search_copy` | string | `pending` until the searchable copy is written, then `written` |

#### Macros

| Macro | Purpose |
|-------|---------|
| `tenx-inflate` | Expands compact events to their original text |
| `tenx-inflate-debug` | Same as above but keeps intermediate fields for debugging |
| `tenx-message(1)` | Utility macro to display messages in search results |
| `tx` | Written in front of a search: searches compact events by what the original lines say, with the search-time fields of their original sourcetype (see Usage and [Fields of the Original Sourcetype](#fields-of-the-original-sourcetype)) |
| `tenx-events` | Where the compact events are: the index and sourcetype `tx` and the dashboards read |
| `tenx-raw-events` | Raw events of the same sources, such as those indexed before the Receiver, that `tx` returns as they are; names none by default (see [Raw Events from Before the Receiver](#raw-events-from-before-the-receiver)) |
| `tenx-templates` | Where the searchable copies of the templates are, for `tx` |

#### Search Surfaces

| Surface | Purpose |
|---------|---------|
| `` `tx` <search> `` | Macro: searches compact events by what the original lines say, from the search bar, Dashboard Studio, saved searches and alerts (see Usage) |
| `tenxprefilter` | Generating command the `tx` macro runs once per search, in its subsearch, to select the compact events to expand; not typed |
| `tenxjobfield` | Generating command the `tx` macro runs in the subsearches of its later steps, to read back what `tenxprefilter` stored on the search; not typed |
| `\| tx <search>`, `\| tenxsearch searchstring="..."` | Generating commands that run a rewritten search and write every event out through Python; kept so saved searches written with them keep working |
| `appserver/static/dashboard.js` + `javascript/search/tenx_search_hook.js` | Loaded on every classic dashboard in an app that carries `dashboard.js`; routes panel searches through `/tenx-search` |
| `/tenx-search` REST endpoint | Rewrites a search and returns an ordinary job id; what the dashboard hook calls |

#### Background Searches

Five saved searches run on a schedule, on the search head, as the app's scheduled searches. The
"Measured" column gives the scheduler's run time per run over 24 hours on the Splunk Cloud trial of
[Search Cost on Compact Events](#search-cost-on-compact-events) (`index=_internal sourcetype=scheduler`),
with 604,669 compact events indexed in the previous 7 days, 5,244 templates and the compiled alerts of
that measurement: the number of runs, the median and the longest.

| Saved search | Schedule | What it reads and does | Grows with | Measured |
|--------------|----------|------------------------|------------|----------|
| Consume KV | every 5 minutes | `\| makeresults` starts the alert action `tenx_dml_to_kv`, which reads the template records indexed since the last one it stored and stores them in the KV store, with their searchable copies. A longer interval delays new templates and skips none | New template records since the last run | 202 runs: the search 0.01 s; the alert action 0.73 s, longest 3.92 s |
| Recompile Compiled Alerts | every 15 minutes | Runs `tenxrecompile`, which compiles each alert made on the Alerts page again so it picks up new templates: one search over every template record for each distinct word of each alert. Rewrites an alert only when its compiled form changed | Compiled alerts, their words, and stored templates | 68 runs: 3.82 s, longest 5.07 s |
| Rebuild Field Replay | every hour | Runs `tenxreplay`. A check first: one `tstats` by index, host, source, sourcetype and `tenx_sourcetype` over the compact events indexed in the last 7 days, of any event date; a read of the newest event of each sender; a `walklex` over the lexicons of the compact indexes, all time; and REST reads of the configuration and of the templates stored since the last sample. When these give the digest the last rebuild recorded, it stops there. Otherwise, and on its first run of each day, it rebuilds: a sample of up to 100,000 recent compact events of each original sourcetype and index not sampled before (or the events of the templates stored since, when they are at most 500), two `tstats dc()` over every compact event of all time per 400 indexed field names, one overall and one by `tenx_sourcetype`, a test of every rule on made-up events, and the writes of the replay macros | The check: compact events of the last 7 days, senders, and buckets of the compact indexes. The rebuild: buckets of the compact indexes over all time | 17 runs: 15.32 s, longest 34.01 s |
| Rebuild Field Replay When New | every 5 minutes | Runs `tenxreplay` as one `tstats` over the compact events indexed in the last ten minutes, and rebuilds the replay over the last 7 days only for an original sourcetype, or a sourcetype with a source, host or index, it does not cover yet | Compact events of the last ten minutes | 201 runs: 0.69 s, longest 1.84 s |
| Keep Template Answers | every 15 minutes | Runs `tenxdictwarm`, which reads from `_audit` the `tx` searches of the last 20 minutes and, for their words and those searched in the last 7 days (at most 1,000), completes the `tx` prefilter's kept answers with the template records stored since, or reads every template record for a word without one and once a day | Distinct searched words, and stored templates for the daily read | Not measured |

Two more run only by hand: **Backfill KV**, the same template load from the start of the index after the KV store was emptied or restored, and **Template Store Gap**, which counts the template hashes indexed against those stored, as the Health page does.

The Overview and Health pages and the field replay searches read the `tenx-events` macro; naming the compact index there (Installation step 5) sets what they read.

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
| `tenx_search_builder.py` | Compiles a user search into a search over compact events |
| `tenx_spl_parser.py` | Grammar and AST for the search terms the builder rewrites |
| `tenx_search_manager.py` | Search jobs and the template dictionary lookups |
| `tenx_alert_compiler.py` | Save-time compile of an alert into native SPL |
| `tenx_dml_to_kv.py` | Alert action that populates KV store from template JSON |
| `tenx_dml_builder.py` | Core logic for parsing templates into KV-storable format |
| `tenx_util.py` | Utility functions (REST client, logging, config loading) |
| `tenx_consts.py` | Default configuration constants |
| `tenx_kv_intf.py` | KV store interface (get/create entries) |
| `tenx_dml_intf.py` | DML sourcetype interface (submit events) |
| `tenx_dict_warm.py` | The `tenxdictwarm` command, run every 15 minutes by the Keep Template Answers saved search: keeps the `tx` prefilter's template answers for the words searched |
| `tenxreplay.py` | The `tenxreplay` command, run by the Rebuild Field Replay saved searches: writes the replay macros `tx` runs |
| `tenx_replay_builder.py` | Turns the props of the original sourcetypes into the replay macros |
| `tenx_search_report.py` | Says which saved searches, alerts and dashboard panels change when a source moves to compact events (see [Which Searches Change](#which-searches-change-when-a-source-moves)) |

---

## Where the Receiver Runs

The Receiver runs in three arrangements, each with its own setup section:

| Arrangement | What happens | Setup |
|---|---|---|
| Beside a heavy forwarder | The heavy forwarder parses the events with its add-ons and writes the chosen sourcetypes to its ingest actions file destination; Fluent Bit and the Receiver on the same host compact them, and the heavy forwarder sends the compact events to the indexers with its own outputs | [Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder) |
| Beside Fluent Bit or Fluentd, sending to the HTTP Event Collector | Fluent Bit reads the logs and hands each record to the Receiver, then sends the template records and compact events to the HTTP Event Collector (HEC) | [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver) |
| Universal Forwarder relay lines | Fluent Bit writes the Receiver's compact events to files, with the attached fields and each event's time, and a Universal Forwarder reads them | [Universal Forwarder Relay Lines](#universal-forwarder-relay-lines) |

Beside a heavy forwarder, the heavy forwarder's index-time rules (index overrides, masks such as
`SEDCMD` and `_raw` rewrites, and `nullQueue` filters) apply before compaction, and no HEC token is
needed. Sources whose raw events depend on index-time masks or filters go through this arrangement.

With the Receiver on each host, ahead of the heavy forwarder, those rules, and the index-time rules
of the original sourcetype on the indexers, apply to raw events only: a value such a mask hides on raw
events is readable after expansion, and events such a filter drops are indexed and counted against
the license. The Health page lists each original sourcetype whose index-time masks, as the search
head's props define them, do not apply to its compact events; `tenxreplay` records them in
`masked_at_index_time`.

---

## Installation

### Prerequisites

- Splunk Enterprise 9.4 through 10.6, or Splunk Cloud Platform (checked on 10.7; see [Splunk Cloud Platform](#splunk-cloud-platform))
- Python 3.9 or later, as shipped with those versions of Splunk
- Admin access to install apps

### Installation Steps

1. **Install the package file:**
   ```bash
   $SPLUNK_HOME/bin/splunk install app tenx-for-splunk-<version>.tar.gz
   ```

   In a shell without a Splunk login, add `-auth <user>:<password>`.

2. **Restart Splunk:**
   ```bash
   $SPLUNK_HOME/bin/splunk restart
   ```

3. **Verify installation:**
   - Navigate to Settings > Apps in Splunk Web
   - Confirm "Log10x App" appears in the app list

4. **Create the template index:**
   - Create an index named `tenx_dml` where events are stored: on a standalone instance
     `curl -k -u admin https://localhost:8089/services/data/indexes -d name=tenx_dml`, on an indexer
     cluster a `[tenx_dml]` stanza with `repFactor = auto` in an `indexes.conf` of the cluster
     bundle. Templates arrive there as `tenx_dml_raw_json` and count against the Splunk licence
     like any indexed event; their searchable copy, written there with `collect` (sourcetype
     `stash`, source `tenx_dml_pure`), does not. Compact events (`tenx_encoded`) go to any index.

5. **Point the app at your compact index:** set the `tenx-events` macro to the compact index.
   Every `tx` search, the Overview and Health pages and the field replay searches start from this
   macro, so it decides which indexes they read. See
   [Pointing the Pages at Your Compact Events](#pointing-the-pages-at-your-compact-events).

6. **Load templates already indexed:** run the backfill search once, see
   [Loading Templates Indexed Earlier](#loading-templates-indexed-earlier).

### Upgrading

Install the new package over the installed app with the command of step 1, then restart Splunk so
Splunk Web serves the new dashboard script. The app keeps its local settings: the `tenx-events`
macro, saved search schedules and the template collection. The app and the Receiver can be
upgraded in either order.

Where the `tenx-events` macro was never set, the pages and `tx` read the indexes each role
searches by default; set it to the compact index. A `tenx-events` macro set on an earlier version
keeps its value. Add `tenx_sourcetype::*` to its sourcetype clause, as the default now has it, so
`tx` also reads compact events that carry `tenx_sourcetype` under another sourcetype.

The field map tool and its saved searches, Field Map Events Without Fields and Field Map Dropped
Events, are no longer part of the app. Where a field map is installed, move its source off the map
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

- **Templates.** The template records stay in the `tenx_dml` index, and the template store is
  rebuilt from them, from the start of the index, with
  `| makeresults | sendalert tenx_dml_to_kv param.from=0` (see
  [Loading Templates Indexed Earlier](#loading-templates-indexed-earlier)). Keep the `tenx_dml`
  index at least as long as the longest-kept compact index, or include the `tenx_dml` collection in
  the KV store backups.
- **Fields of the original sourcetype.** The field replay keeps an original sourcetype's fields
  while compact events of that sourcetype remain in the indexes `tenx-events` names.
  `replay_expire_days` in `tenx_config.conf` (400 by default; 0 keeps them forever) sets when a
  sourcetype with no compact event left, and unseen for that many days, loses them.
- **Moving a source back to raw.** Send its events raw again and name them in the
  `tenx-raw-events` macro: one `tx` search then returns the compact events of the earlier period
  and the raw events of the later one (see
  [Raw Events from Before the Receiver](#raw-events-from-before-the-receiver)).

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
│   ├── commands.conf            # The tenxprefilter, tenxjobfield, tx, tenxsearch, tenxrecompile and tenxreplay commands
│   ├── macros.conf              # SPL macros, including tx
│   ├── props.conf               # Sourcetype definitions
│   ├── restmap.conf, web.conf   # The /tenx-search and /tenx-alert endpoints
│   ├── savedsearches.conf       # Consume KV, Backfill KV, Recompile Compiled Alerts, Rebuild Field Replay,
│   │                            # Rebuild Field Replay When New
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
# Index for processed template data
dest_dml_index = tenx_dml

# Sourcetype for processed templates
dml_source_type = tenx_dml_pure

# KV store collection name
collection_name = tenx_dml

# Placeholder for timestamp in templates
timestamp_placeholder = __TENX_TS__

# Character separating variables in templates
variable_separator = $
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
action, so run the search above. A run that stops before it ends leaves stored and copied what it
finished, and the next run continues; the Health page shows the last run that did not finish.

The Health page counts the template hashes indexed against those stored; `tx` warns
when Consume KV failed, is still loading, or has not run for fifteen minutes.

### Adding Custom Sourcetypes for Compact Events

To use 10x with custom sourcetypes, add to `props.conf`:

```ini
[my_custom_sourcetype]
REPORT-tenx = tenx-hash-vars-extraction
```

This applies the field extraction that parses compact events into `tenx_hash`, `tenx_var_0`, and `tenx_vars` fields.

### Pointing the Pages at Your Compact Events

Every `tx` search, the Overview and Health pages and the field replay searches start from the
`tenx-events` macro, so it decides which indexes they read. Its default,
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

Needs the Receiver at release 1.1.183 or later.

An add-on keys its event types, tags and field rules on its sourcetype, so its data models do not read
compact events indexed as `tenx_encoded`. Where the Receiver attaches the fields those models read
(its `compactFields` option), the instances that parse the compact events can index each one under its
original sourcetype instead. Add this line to a `local/props.conf` of the app on the indexers or the
heavy forwarder that parse them:

```
[tenx_encoded]
TRANSFORMS-tenx_type = tenx-original-sourcetype
```

An event that carries `tenx_sourcetype` is then indexed under its first value, once the rules of
`tenx_encoded` have parsed it. Set `tenx_sourcetype` to the sourcetype the raw events are searched
under, after any rename the add-on makes while it parses them. To limit the rule to some sources, put
the line in a `[source::<source>]` or `[host::<host>]` stanza in place of `[tenx_encoded]`.

Turn it on only for sources whose Receiver attaches the fields that the add-on's event types and models
read; without them, an event can count in a model with those fields empty. A Universal Forwarder's
compact files carry attached fields only as relay lines (see "Universal Forwarder Relay Lines"), so
leave out sources whose files hold the compact text alone.

`tx` and the dashboards find these events by `tenx_sourcetype` and expand them as before. A field
the Receiver attached and the expanded text also holds keeps the extracted values alone, once the
"Rebuild Field Replay" saved searches have run. On the file routes, behind a heavy forwarder or a
Universal Forwarder, the Receiver attaches the fields with `compactFieldsForm text`, `compactFieldsKey
meta` and `compactFieldsSeparator ::`, and `[tenx-record-unwrap]` adds them to the event's indexed fields.

On the route of [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver), give the Receiver the
source's profile, such as `@run/fields/windows-security-xml.yaml`, and leave the three options above
unset. Each compact record then comes back with its fields as one JSON object under `fields`.

Fluent Bit's Splunk output with `event_key` sends that value as the event and leaves `fields` out. In
the second process, replace the compact events' `modify` filter and output with these:

```
[FILTER]
    Name              modify
    Match             tenx.src.app
    Add               tenx_sourcetype <original sourcetype>

[FILTER]
    Name              nest
    Match             tenx.src.app
    Operation         lift
    Nested_under      fields
    Add_prefix        fields.

[FILTER]
    Name              modify
    Match             tenx.src.app
    Rename            tenx_sourcetype fields.tenx_sourcetype
    Rename            log event
    Add               sourcetype tenx_encoded
    Add               index <compact index>
    Add               source <original source>

[FILTER]
    Name              nest
    Match             tenx.src.app
    Operation         nest
    Wildcard          fields.*
    Nest_under        fields
    Remove_prefix     fields.

[FILTER]
    Name              record_modifier
    Match             tenx.src.app
    Allowlist_key     event
    Allowlist_key     fields
    Allowlist_key     sourcetype
    Allowlist_key     index
    Allowlist_key     source

[OUTPUT]
    Name              splunk
    Match             tenx.src.app
    Host              <HEC host>
    Port              8088
    Splunk_Token      ${HEC_TOKEN}
    TLS               On
    splunk_send_raw   On
    Retry_Limit       False
```

The filters move `tenx_sourcetype` in with the attached fields and make each record an HTTP Event
Collector event, which `splunk_send_raw On` sends as it stands. The HEC indexes every key of `fields`,
and a list as several values. Set `source` to the source of the raw events, which the Windows add-on
reads.

The last filter drops every other key of the record. The HEC refuses a request whose record holds a key
it does not read, such as those a `kubernetes` filter adds. Fluent Bit does not send that request again.

Some add-ons set the sourcetype from the event text, as the FortiGate add-on does from `type`. For such
a source, put one `modify` filter per value in place of the first one:

```
[FILTER]
    Name              modify
    Match             tenx.src.app
    Condition         Key_value_equals $fields['type'] traffic
    Add               tenx_sourcetype fortigate_traffic
```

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
expanded and given the fields of their original sourcetype (see
[Fields of the Original Sourcetype](#fields-of-the-original-sourcetype)). Only `tx` reads this
macro; the dashboards and the field replay read `tenx-events` alone.

When the indexes a `tx` search reads hold raw events of the original sourcetype of its
compact events, in its time range, and `tenx-raw-events` does not name them, the search shows a
warning. The check needs compact events that carry `tenx_sourcetype` (see
[Fields of the Original Sourcetype](#fields-of-the-original-sourcetype)); without it, set the
macro when a source moves to the Receiver.

### Events Sent as Text

The Receiver sends some events as their own text, in the same stream and sourcetype as the compact
events: an event of 65,535 characters or more and, with its `templateCreateAfter` option, an event
whose template it has not made yet. A compact event starts with `~`; an event sent as text never
does, so the app tells the two apart by that first character.

The Receiver's Forward output, which Fluent Bit, Fluentd and Vector read back, starts every compact
event with `~`. A compact event that reaches Splunk without it is returned as it is, as text.

The `tx` macro, the `| tx` command, the dashboard hook and compiled alerts find such an event by the
words of its text and return it as it is, without `tenx_expand_refused`. Its `_time`, and through
the `tx` macro its fields, are those of a compact event of the same line. The dashboard counts it in its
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

The words after `tx` are ordinary SPL, applied to the expanded lines. Phrases,
`field=value`, `field IN (...)`, wildcards at the start or end of a word, `NOT`, `OR`, `AND`
and parentheses behave as on the original data, with Splunk's precedence. The fields
are the ones Splunk extracts from the original lines, key=value pairs and JSON alike, and those
the original sourcetype's add-on defines (see [Fields of the Original Sourcetype](#fields-of-the-original-sourcetype)).
Searching an IP address, a hostname or an ID works the same way: the words go after `tx`,
whether they are values or template text. A wildcard inside a word and `TERM()` of part of a
longer term match as on the original lines outside `NOT`; [Words Under `NOT`](#words-under-not)
covers them under `NOT`.

**Classic dashboards.** `dashboard.js` loads on every classic dashboard of this app and routes
the panel's search through the app's REST endpoint. Panels keep their SPL. Panels in other apps
put the `tx` macro in their SPL, as Dashboard Studio panels do.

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
  `no-template`. Compiled alerts take it at the next recompile, within 15 minutes.
- With the Receiver's `templateCreateAfter` option, an event whose template the Receiver has not
  made yet arrives as its own text, and the `tx` macro, the `| tx` command, the dashboard hook and
  compiled alerts find it by its words (see [Events Sent as Text](#events-sent-as-text)).
- While the KV store is loaded again after it was emptied or restored, `tx` keeps expanding events,
  and a word of a template not yet stored selects its events once the load stores it; the Health
  page shows the load.

### Search Cost on Compact Events

Which searches expand events depends on how a source's compact events are indexed.

**Searches that read compact events as indexed.** These run without `tx` and expand nothing:

- `tstats` and counts by index, host, source or `tenx_sourcetype`, on any compact event, such as
  `| tstats count where index=<index> by host`. On the heavy-forwarder and Universal Forwarder file
  routes, a count per pattern, `| tstats count where index=<index> by tenx_pattern` (see
  [Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder)).
- On a source whose Receiver attaches its add-on's fields (the source's field profile) and whose
  compact events are indexed under their original sourcetype (see
  [Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)), a
  search written as on the raw events, without `tx`, that reads only attached fields: tags, event
  types, field comparisons, and the CIM data models and their accelerations, through `tstats` or a
  `datamodel` search. The first table below measures this on Windows Security XML events; the data
  models were also checked, for equal results, on Windows Security as classic text and on FortiGate
  (see [Sources and Routes](#sources-and-routes)).

**`tx` reads the original text.** A keyword search, a field the Receiver does not attach, and any
search over a source without a field profile need `tx`, which expands the compact events its
prefilter selects. Its cost is a part per search plus a part per selected event (see
[Sizing a Search](#sizing-a-search)).

**Compiled alerts.** An alert saved on the **Alerts** page runs as native SPL: a prefilter of the
template hashes that carried its words when it was compiled, then `tenx-inflate`, with no Python at
run time (see [Save-time alert compilation](https://github.com/log-10x/splunk-app/blob/main/SAVE_TIME_ALERTS.md)).
An alert with field conditions and no keyword has no prefilter: each run expands every compact event
of its sourcetype in range, and the Alerts page flags it for review when it is saved.

#### What `tx` Runs

`tx` is a macro (`default/macros.conf`). For each search it runs four steps:

1. **Prefilter.** A subsearch runs `tenxprefilter` (`bin/tenx_prefilter.py`) once. The command reads
   the search's text from its job over REST, parses the words after `tx`, and finds the templates
   that carry each word. The answer for a word comes from the `tenx_dict_cache` collection, completed
   with the template records stored in the hours since it was kept; for a word with no kept answer,
   and once a day, one search reads every template record (`| inputlookup tenx-dml-lookup`). The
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

#### Measured on Splunk Cloud Platform

Splunk Cloud Platform trial stack: Splunk 10.8.0.2, one node, 4 vCPU and 6,182 MB of memory; this app
at 1.3.5, the Windows add-on 12.0.0 and CIM 8.9.0. Each search ran five times on the raw index and
five times on the compact index, alternating which ran first, over the set's own time range. The
tables give the median of runs 2 to 5 of the job's run time (`runDuration`), in seconds; events read
is the job's `scanCount`. The app's scheduled searches ran during the measurement.

The sets, each indexed raw and compact:

- Windows Security: 8,311 Windows Security XML events, and the same events copied 24 times with
  shifted times and record ids, 199,464 events (258,348,104 bytes raw, 1,880 templates).
- Application logs: 197,430 lines of the OpenTelemetry demo, Kubernetes JSON (214,841,731 bytes raw,
  3,364 templates).

Windows Security XML, 199,464 events, with the Receiver's profile `@run/fields/windows-security-xml.yaml`
(42 attached fields) and the compact events indexed as `XmlWinEventLog`. The compact side is searched as
typed, without `tx`, except in the last row, which read all 199,464 compact events where the raw
search read 4,272:

| Search | Raw s | Compact s | Compact / raw | Events, raw and compact | Results, raw and compact |
|---|---|---|---|---|---|
| `tag=authentication action=failure` | 0.544 | 0.385 | 0.71 | 2,400 and 2,400 | 2,400 and 2,400 |
| `\| tstats summariesonly=false count from datamodel=Authentication where index=<index> by Authentication.action` | 0.840 | 0.738 | 0.88 | 3,696 and 3,696 | 2 and 2 rows |
| `EventCode=4625 \| stats count by user` | 0.235 | 0.211 | 0.90 | 1,200 and 1,200 | 50 and 50 rows |
| `\| tstats summariesonly=false count from datamodel=Change where index=<index> by All_Changes.object_category All_Changes.action` | 8.942 | 3.328 | 0.37 | 8,448 and 8,448 | 5 and 5 rows |
| `` `tx` tag=authentication action=failure `` | 0.528 | 135.440 | 256 | 2,400 and 2,400 | 2,400 and 2,400 |

Without a field profile, compact events indexed as `tenx_encoded`, searched through `tx` (the `tstats`
rows run without it, by `tenx_sourcetype` on the compact side). Every row returned the same number
of events and of results on both sides:

| Set | Search | Raw s | `tx` s | `tx` / raw | Events read, raw and `tx` |
|---|---|---|---|---|---|
| Application, 197,430 | `info` (56,353 events) | 0.990 | 15.197 | 15.3 | 56,353 and 126,041 |
| Application, 197,430 | `action` (20 events) | 0.166 | 2.167 | 13.1 | 20 and 160 |
| Application, 197,430 | `kubernetes.container_name=cart` | 0.601 | 17.785 | 29.6 | 39,914 and 197,430 |
| Application, 197,430 | `kubernetes.container_name=cart cart` | 0.686 | 6.460 | 9.4 | 39,914 and 39,927 |
| Application, 197,430 | `\| stats count by kubernetes.container_name` | 1.031 | 13.706 | 13.3 | 197,430 and 197,430 |
| Application, 197,430 | `\| timechart span=1d count by kubernetes.container_name` | 1.103 | 14.457 | 13.1 | 197,430 and 197,430 |
| Application, 197,430 | `\| tstats count by host source` | 0.139 | 0.143 | 1.03 | 197,430 and 197,430 |
| Windows, 8,311 | `tag=authentication action=failure` | 0.279 | 5.660 | 20.3 | 178 and 8,311 |
| Windows, 8,311 | `EventCode=4663` | 0.629 | 6.041 | 9.6 | 7,649 and 8,311 |
| Windows, 8,311 | `\| stats count by EventCode` | 0.435 | 3.350 | 7.7 | 8,311 and 8,311 |
| Windows, 199,464 | `images` (45,456 events) | 1.109 | 24.680 | 22.3 | 45,456 and 46,921 |
| Windows, 199,464 | `anonymous` (24 events) | 0.228 | 3.638 | 15.9 | 24 and 24 |
| Windows, 199,464 | `tag=authentication action=failure` | 0.568 | 103.495 | 182 | 4,272 and 199,464 |
| Windows, 199,464 | `EventCode=4663` | 12.258 | 111.508 | 9.1 | 183,576 and 199,464 |
| Windows, 199,464 | `EventCode=4663 4663` | 11.637 | 104.162 | 9.0 | 183,576 and 183,576 |
| Windows, 199,464 | `\| stats count by EventCode` | 6.574 | 50.673 | 7.7 | 199,464 and 199,464 |
| Windows, 199,464 | `\| timechart span=1d count by EventCode` | 6.787 | 51.201 | 7.5 | 199,464 and 199,464 |
| Windows, 199,464 | `\| tstats count by host source` | 0.136 | 0.142 | 1.05 | 199,464 and 199,464 |
| Windows, 199,464 | `\| tstats count by sourcetype` (raw), `by tenx_sourcetype` (compact) | 0.129 | 0.141 | 1.10 | 199,464 and 199,464 |

The ratio follows the events read. A word selects its events and the events of the templates that
carry it; a field comparison or a tag selects every compact event in range (see
[How `tx` Chooses the Events to Expand](#how-tx-chooses-the-events-to-expand)), where Splunk reads
only the raw events that hold the index terms of the comparison.

Compiled alerts, saved through the **Alerts** page's endpoint and run ad hoc five times each, against
the same search on the raw index (medians of runs 2 to 5). Each returned the same events as the raw
search. `EventCode=4625` is a field condition with no keyword, so its alert has no prefilter and reads
every compact event in range. The compiler reads a field name that holds a dot as a search term, so
`kubernetes.container_name=cart` compiled with a prefilter of the templates that carry `cart`:

| Set | Alert search | Raw s | Compiled alert s | Events read, raw and compiled | Events |
|---|---|---|---|---|---|
| Application, 197,430 | `action` | 0.169 | 0.456 | 20 and 160 | 20 |
| Application, 197,430 | `kubernetes.container_name=cart` | 0.637 | 10.436 | 39,914 and 39,927 | 39,292 |
| Windows, 8,311 | `account` | 0.170 | 0.561 | 20 and 28 | 20 |
| Windows, 8,311 | `EventCode=4625` | 0.194 | 3.556 | 50 and 8,311 | 50 |
| Windows, 199,464 | `anonymous` | 0.173 | 0.560 | 24 and 24 | 24 |
| Windows, 199,464 | `EventCode=4625` | 0.286 | 72.816 | 1,200 and 199,464 | 1,200 |

`field_narrowing` in `tenx_config.conf` sets whether a field comparison narrows the events `tx`
selects; it is `false` as shipped. With `splunk`, the compact events must hold the index terms Splunk
requires of raw events for the comparison; with `true`, the value is read as a word. Medians of runs 2
and 3, results equal to raw in every cell:

| Search | `false` | `splunk` | `true` |
|---|---|---|---|
| Application, `kubernetes.container_name=cart` | 17.785 s, 197,430 read | 5.977 s, 39,927 read | 7.024 s, 39,927 read |
| Windows 199,464, `EventCode=4663` | 111.508 s, 199,464 read | 106.015 s, 183,576 read | 103.951 s, 183,576 read |
| Windows 199,464, `tag=authentication action=failure` | 103.495 s, 199,464 read | 103.206 s, 199,464 read | 102.836 s, 199,464 read |

With `splunk`, the tag search showed on every run the warning that Splunk's index terms for the
comparison could not be read.

#### Sizing a Search

A search that reads compact events as indexed took 0.37 to 1.10 times the raw time in the tables
above, and reads nothing from the template store.

The time of a `tx` search is a part per search plus the events its prefilter selects times a time per
event:

- **Per search.** A `tx` saved search that read no event took 2.1 to 2.3 s, of which 1.5 s was the
  subsearch where the prefilter runs (the job's `dispatch.evaluate.search`). Searches that expanded 20
  to 24 events took 2.2 to 3.6 s.
- **Events selected.** The events read on the compact side (`scanCount`). They follow the words: in the
  tables, a word read 1.0 to 8 times the events that hold it, and a field comparison or a tag every
  event in range.
- **Per selected event,** on this one node, from the two Windows sets (199,464 and 8,311 events, the
  difference in time over the difference in events): `stats count by EventCode` 0.25 ms; the tag
  search, which runs the add-on's event types and tags, 0.51 ms; `EventCode=4663`, which returns every
  event with its fields, 0.55 ms. Application logs, 197,430 events, less 2.2 s per search: 0.06 ms for
  `stats` and `timechart`, 0.08 ms for the field search that returns events. The same searches on the
  raw events: 0.005 to 0.07 ms per event read.
- **Field replay** is the largest step per event. In the tables, the Windows tag search took about
  twice the time of `stats count by EventCode` over the same 199,464 events (103.5 s against 50.7 s),
  and on Splunk Enterprise 10.4.3 with the FortiGate add-on (100,000 events) field replay was 72 to 75%
  of a `tx` search's indexer CPU. Searches that transform their events run only the rules behind the
  fields they read.
- **Template store.** A word with no kept answer reads every template record in the prefilter's
  subsearch; the expansion looks up only the templates of the events it expands. On the trial, with
  the store raised from 5,244 to 405,244 templates by 400,000 made-up records no event uses (medians
  of 4 runs, Windows set of 199,464 events):

  | Search | 5,244 templates | 405,244 templates |
  |---|---|---|
  | `` `tx` anonymous ``, no kept answer | 2.37 s, subsearch 1.27 s | 7.12 s, subsearch 6.03 s |
  | `` `tx` anonymous ``, kept answer | 1.76 s, subsearch 0.68 s | 1.69 s, subsearch 0.62 s |
  | `` `tx` \| stats count by EventCode `` | 61.5 s | 61.8 s |
  | Recompile Compiled Alerts, one run with the measurement's compiled alerts | 9.9 s | 84.4 s |

  A word with a kept answer reads only the records stored since. The "Keep Template Answers" search
  keeps the answers of the words every role searches (see [Background Searches](#background-searches)).
  Recompile Compiled Alerts reads every template record once for each word of each compiled alert.

The per-event figures come from one node; how the expansion divides across several indexers was not
measured. For a daily volume, the events a search selects are the events in its time range that its
words select: the Windows sets average 1,295 bytes of raw text per event, the application set 1,088.

### How `tx` Chooses the Events to Expand

The subsearch of `tx` runs `tenxprefilter` once per search. The command reads the search's own text,
takes the words after `tx`, finds which templates carry each word, and selects the compact events
that carry each word as a value or through their template. Templates are read from the KV store the
expansion uses. A word a rendered timestamp could print, a word with a character outside a-z and
0-9, and a word carried by more than 5,000 templates select nothing on their own, and a `NOT`, a
field comparison, or an `OR` with any of these selects every event in range. A run of digits
narrows unless a stored template's timestamp could print it (a year, two digits of a time, a
fraction of that length). The search after `tx` then applies the full terms, so the selection may
be wider than the result, never narrower. A `tx` word search reads the template store (see
[Sizing a Search](#sizing-a-search)). The answer for each word is kept in the `tenx_dict_cache`
collection, which admin and sc_admin write: their searches keep the answers of their words, and the
"Keep Template Answers" search, every 15 minutes, keeps those of the words any role searched in the
last 7 days. A search for a word with a kept answer reads only the templates stored in the hours
since. Every template is read again once a day, after the app is installed or upgraded, and after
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
  -v <fluent-bit-in.conf>:/fluent-bit/etc/fluent-bit.conf:ro -v <log folder>:/logs fluent/fluent-bit:5.1.5
docker run -d --name tenx-receiver --network container:tenx-fluentbit-in log10x/edge-10x:1.1.183 \
  @run/input/forwarder/fluentbit @apps/receiver receiverOptimize true varMaxRecurIndexes 0 \
  timestampZone UTC timestampMaxPerObject 1 groupJoinLines false
docker run -d --name tenx-fluentbit-back --network container:tenx-fluentbit-in --env-file <env file> \
  -v <fluent-bit-back.conf>:/fluent-bit/etc/fluent-bit.conf:ro -v <log folder>:/logs fluent/fluent-bit:5.1.5
```

`groupJoinLines false` keeps each forwarder record one Splunk event; without it, the Receiver joins a
record that reads as a continuation line, such as a line of a stack trace, to the event before it.
`<network>` is a Docker network from which the HEC is reachable. The env file sets
`HEC_TOKEN=<HEC token>`, for a token that may write to `tenx_dml` and the compact index. The Receiver
and the second process run in the first one's network, so restart them after each restart of the
first. With `Retry_Limit False`, Fluent Bit keeps the records it reads in the meantime and sends them
when the Receiver is back.

The first process, `fluent-bit-in.conf`, with one `tail` input per log file:

```
[SERVICE]
    storage.path      /logs/flb-storage

[INPUT]
    Name              tail
    Path              /logs/<log file>
    DB                /logs/<log file>.db
    Tag               src.app
    Read_from_Head    true
    storage.type      filesystem

[OUTPUT]
    Name              forward
    Match             src.*
    Host              127.0.0.1
    Port              24224
    Retry_Limit       False
```

The second process, `fluent-bit-back.conf`: the template records go to `tenx_dml`, and each source's
compact events to the compact index.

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
    event_index       tenx_dml
    event_source      fluent-bit-tenx
    event_sourcetype  tenx_dml_raw_json
    Retry_Limit       False

[FILTER]
    Name              modify
    Match             tenx.src.app
    Add               tenx_sourcetype <original sourcetype>

[OUTPUT]
    Name              splunk
    Match             tenx.src.app
    Host              <HEC host>
    Port              8088
    Splunk_Token      ${HEC_TOKEN}
    TLS               On
    event_index       <compact index>
    event_sourcetype  tenx_encoded
    event_key         $log
    event_field       tenx_sourcetype $tenx_sourcetype
    Retry_Limit       False
```

The `modify` filter gives each record the sourcetype its raw events have, and
`event_field tenx_sourcetype $tenx_sourcetype` sends it as an indexed field, which `tx` reads and
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype) uses.

A multi-line source takes a multiline parser with `flush_timeout 30000` on its `tail` input, as the
Windows sources below do. Every `rewrite_tag` filter takes `Emitter_Storage.type filesystem` and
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

`tx` gives an expanded event the search-time knowledge of its original sourcetype, as its add-on
defines it: field extractions, aliases, calculated fields, lookups, event types and tags.

```spl
index=wineventlog `tx` tag=authentication action=failure
index=wineventlog `tx` EventCode=4625 | stats count by user
```

### Sources and Routes

How the original sourcetype, the attached fields and the event time reach a compact event, by route:

| Route | Where the Receiver runs | How `tenx_sourcetype` and the attached fields arrive | `_time` of a compact event |
|---|---|---|---|
| Fluent Bit or Fluentd to the HTTP Event Collector ([Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver)) | Beside the forwarder; with Fluent Bit, in its network | As HEC indexed fields: with Fluent Bit, the `splunk` output's `event_field` and the event's `fields` | The first timestamp in the original line, or the time Splunk indexed it when the line has none |
| Heavy forwarder file destination ([Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder)) | On the heavy forwarder's host | `[tenx-record-unwrap]` on the heavy forwarder, from each line | The time the heavy forwarder gave the raw event, marked `tenx_time=sender` |
| Universal Forwarder relay lines ([Universal Forwarder Relay Lines](#universal-forwarder-relay-lines)) | Beside Fluent Bit, which writes the files a Universal Forwarder reads | `[tenx-relay-line]` and `[tenx-record-unwrap]` on the indexer or heavy forwarder that parses them | The line's time, marked `tenx_time=sender` |

Sources checked against the same events indexed raw, on Splunk Enterprise 10.4.3 and Splunk Cloud
Platform 10.7 (results in the
[listing's checks](https://github.com/log-10x/splunk-app/blob/main/splunkbase/LISTING.md#checks-run-on-this-package)):

| Source | Add-on | Through `tx` | CIM data models on compact events under the original sourcetype |
|---|---|---|---|
| Windows Security, rendered XML (`XmlWinEventLog`) | Splunk Add-on for Microsoft Windows 12.0.0 | Original text, and the add-on's search-time fields | Authentication, Change |
| Windows Security, classic text (`WinEventLog:Security`) | Splunk Add-on for Microsoft Windows 12.0.0 | Original text, and the add-on's search-time fields | Authentication, Change, Endpoint (Processes) |
| FortiGate | Fortinet FortiGate Add-on for Splunk 1.6.10 | Original text, and the add-on's search-time fields | Network_Traffic |
| AWS CloudTrail | Splunk Add-on for AWS 8.3.1 | Original text, and the add-on's search-time fields | Searched through `tx` |

The data models read compact events accelerated or not, and through `tstats`. They need the
Receiver at release 1.1.183 or later with the source's field profile, and the one `props.conf` line
in [Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype).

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

   [OUTPUT]
       Name              splunk
       Match             tenx.<tag of the source>
       Host              <HEC host>
       Port              8088
       Splunk_Token      ${HEC_TOKEN}
       TLS               On
       event_index       <compact index>
       event_sourcetype  tenx_encoded
       event_source      XmlWinEventLog:Security
       event_key         $log
       event_field       tenx_sourcetype $tenx_sourcetype
       Retry_Limit       False
   ```

   The compact events must carry the source the add-on expects, as the raw events would: the
   Windows add-on selects Security events by the source `XmlWinEventLog:Security` and sets its CIM
   fields under that source, hence `event_source`. The AWS add-on sets its CloudTrail rules on the
   sourcetype `aws:cloudtrail`, so CloudTrail events need no particular source.

   Add `TLS.Verify Off` for an HTTP Event Collector with Splunk's default self-signed certificate.
   Match each source's own tag, not `tenx.*`: the Receiver also sends its status record, tagged
   `tenx.tenx-stdout`, which an output matching `tenx.*` indexes as a compact event at every start.

   Windows Security events reach the Receiver as the rendered XML of each event, one event per
   record: the form the Windows add-on's `XmlWinEventLog` sourcetype reads. These steps read them
   from files of rendered XML with Fluent Bit's `tail` input and a multiline parser that starts a
   record at `<Event`, the parser in a parsers file named by `Parsers_File` in `[SERVICE]`. Set
   `storage.path` in `[SERVICE]` as well and
   `storage.type filesystem` on the input, so a record the parser completes while the input is paused
   waits on disk:

   ```
   [MULTILINE_PARSER]
       name          win_xml
       type          regex
       flush_timeout 30000
       rule          "start_state"  "/^<Event/"       "cont"
       rule          "cont"         "/^(?!<Event)/"   "cont"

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
3. Run `| tenxreplay` once, or wait for the **Rebuild Field Replay When New** saved search, which
   runs every five minutes. It writes the replay macros from the search head's own props for the
   original sourcetypes found in the compact indexes. **Rebuild Field Replay** rewrites them every
   hour. Its output lists, per original sourcetype, the indexed fields kept on replayed events
   (`kept_indexed_fields`): those fields.conf declares with `INDEXED = true`, and those found on
   the 1,000 most recent compact events or on the most recent event of each index, host, source
   and sourcetype. An indexed field that only older events of a sender carry is kept once
   fields.conf declares it. The output may also warn that some fields set when compact events are
   read take their names from the data and are not cleared on replayed events: names that a
   key=value or JSON extraction takes from the text cannot be listed in advance.

A compact event without `tenx_sourcetype` gets the fields Splunk extracts from its text.

Checked with Splunk Add-on for Microsoft Windows 12.0.0, Splunk Add-on for AWS 8.3.1 and the Fortinet FortiGate Add-on for Splunk 1.6.10 against the same events indexed raw; the results are in the [listing's checks](https://github.com/log-10x/splunk-app/blob/main/splunkbase/LISTING.md#checks-run-on-this-package).

With the Windows add-on's index-time XML profile (`XML_INDEXED_EXTRACTIONS_PIPELINE = typing`), raw
events also carry fields Splunk indexes from the XML. `tx` gives the add-on's search-time fields,
so three fields that depend on that indexing (`xmlns`, `vendor_privilege`, `privilege_id`) are not
on expanded events. `linecount` and `punct` are computed by Splunk from the compact text it indexes,
so on expanded events they differ from the raw event's.

Index-time rules (index overrides, masks, `nullQueue` filters and index-time fields) and where they
apply to compact events are covered in [Where the Receiver Runs](#where-the-receiver-runs).

Through `tx`, a field whose name holds `*`, such as the JSON key `"a*"`, has each value twice on an
event the sender passed whole; on a compact event it is as on the raw event.

For FortiGate, the sender sets `tenx_sourcetype` to `fortigate_traffic`, `fortigate_utm`,
`fortigate_event` or `fortigate_anomaly` by the line's `type=`.

### Event Time by Source

| Source | `_time` of a compact event |
|---|---|
| Windows Security, rendered XML | The event's `SystemTime` |
| FortiGate | With the Receiver at release 1.1.181 or later, the line's own date and time, from its two fields `date=` and `time=`: equal to the raw event's on every FortiGate event of the [Splunk Cloud Platform](#splunk-cloud-platform) check. An earlier Receiver reads `time=` and supplies the date itself, so `_time` can fall on another day |
| Any other line with a timestamp, without `tenx_time=sender` | The first timestamp the Receiver found in the line |
| An event marked `tenx_time=sender`: the heavy-forwarder route, relay lines, or an HEC sender that sets the field | The time the sender gave the event |
| A line without a timestamp | The time Splunk indexed it |

For AWS CloudTrail, the heavy-forwarder route gives each compact event the time the heavy forwarder
gave the raw event with its add-ons. Without `tenx_time=sender`, `_time` is the first timestamp in
the record, which in a CloudTrail record can be
`userIdentity.sessionContext.attributes.creationDate`, before `eventTime`.

A timestamp without a year takes its year from the time the event is processed, so a replayed or
backfilled file from an earlier year gets the wrong year. Splunk guesses the year for such lines
too, and the two guesses can differ. A time from the line applies when it falls between 2,000 days
before indexing and 2 days after (see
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

Searches of compact events need `tx`, except searches that count by index, host and
source. Data models and their accelerations read the original sourcetype's fields. A compact event
does not carry them, so data models do not count it. `tstats` reads the indexed sourcetype, which
on a compact event stays the compact one. A `tstats` search by or on the original sourcetype
therefore counts no compact events. The original sourcetype is in `tenx_sourcetype`, for example
`where (sourcetype=XmlWinEventLog OR tenx_sourcetype=XmlWinEventLog)`. A compact event indexed under
its original sourcetype, as
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)
describes, is read by `tstats` and the data models under that sourcetype, with the fields its
Receiver attached.

Checked on Splunk Enterprise 10.4.3 with the Windows add-on 12.0.0, the AWS add-on 8.3.1, the
FortiGate add-on 1.6.10 and CIM 8.8.0, on 117 saved searches, 18 of them ESCU detections, and two
dashboards over Windows Security, CloudTrail and FortiGate events, each run on the same events raw
and compact; the results are in the
[listing's checks](https://github.com/log-10x/splunk-app/blob/main/splunkbase/LISTING.md#checks-run-on-this-package).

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

Consume KV writes the searchable copies of the templates with `collect` into the `tenx_dml` index,
as events of the search head it runs on. Create that index where the search head's own events are
indexed: on the search head, or on the indexers when the search head forwards its data to them.
Where it is missing, Splunk drops the copies with a warning in `splunkd.log`, and the search
rewrite (the `| tx` and `| tenxsearch` commands, the dashboard hook, compiled alerts) misses words
that only templates hold. The `tx` macro reads the KV store and does not use the copies.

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
and the record's `meta` text as indexed fields. The compact text becomes `_raw`, so only it is counted
against the licence. Files in another folder take the stanza shown above.

The record holds the compact text under `event`: Fluent Bit's tail input takes `Key event`, and the
Receiver `fluentbitInputMessageField event`. The Receiver writes the fields with `compactFieldsForm
text`, `compactFieldsKey meta` and `compactFieldsSeparator ::`. A `sourcetype` key in the record sets
`tenx_sourcetype`; without one, the event keeps the `tenx_sourcetype` of the monitor stanza's `_meta`.

Install the `_indexers` package on the parsing instance before Fluent Bit writes this format. Without
it, the whole line is indexed and counted against the licence, and nothing expands.

### Splunk Cloud Platform

Checked on Splunk Cloud Platform 10.7.0.5: upgrade installs of the app, and a run with CIM 8.8.0,
the Windows add-on 12.0.0 and the FortiGate add-on 1.6.10 over 299,196 Windows Security events in
XML, 1,000,000 as classic text and 1,000,000 FortiGate events, each indexed raw and compact. Every
table of the Authentication, Change, Endpoint Processes and Network_Traffic data models is equal to
raw, and through `tx` the text, time, host and source of every Windows XML and FortiGate event equal
the raw event's. The listing's screenshots come from this run.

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
index=* sourcetype=tenx_dml_raw_json earliest=-15m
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
index=* sourcetype=tenx_encoded earliest=-15m
| head 100
| `tenx-inflate`
```

### Step 5: Validate Results

Compare expanded events to your original logs to ensure accuracy:

```spl
index=* sourcetype=tenx_encoded earliest=-15m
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
original line from the stored template at search time. A template that cannot rebuild its lines
exactly (a back-reference, more than one timestamp, or two templates under one hash) is detected
when stored; its events stay compact and carry `tenx_expand_refused` naming the reason, so every
expanded line is the original line. Splunk computes `linecount` and `punct` from the compact text it
indexes, so on expanded events they differ from the raw event's. The template records that rebuild
the lines stay in the `tenx_dml` index; [Keeping History Readable](#keeping-history-readable) covers
how long to keep them.

Checked line by line against the same events indexed raw: through `tx`, every Windows Security XML
and FortiGate event of the [Splunk Cloud Platform](#splunk-cloud-platform) run returns its original
text, time, host and source, and 5,000 of 5,000
application log lines return byte-identical through the HTTP Event Collector event and raw
endpoints and a file input.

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

1. **Parse variables**: `makemv delim="," tenx_vars`
   - Converts comma-separated variable string to multivalue field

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
| `/servicesNS/{owner}/{app}/storage/collections/data/{collection}/batch_save` | Mark templates whose searchable copy is written |
| `/servicesNS/nobody/{app}/search/jobs` | Run the `collect` search that writes the searchable copy |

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
   index=* sourcetype=tenx_dml_raw_json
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
   index=* sourcetype=tenx_encoded tenx_hash="<your_hash>"
   | head 1
   | `tenx-inflate-debug`
   | table *
   ```

3. **Verify field extraction:**
   ```spl
   index=* sourcetype=tenx_encoded
   | head 5
   | table _raw, tenx_hash, tenx_var_0, tenx_vars
   ```

### Timestamp Shows Wrong Value

1. **Check timestamp precision detection:**
   ```spl
   index=* sourcetype=tenx_encoded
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
