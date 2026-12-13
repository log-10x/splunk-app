# Log10x App

Search-time expansion of 10x compact log events, for Splunk Enterprise 9.4 through 10.6 and Splunk Cloud Platform (checked on 10.7 and 10.8). 10x replaces repetitive patterns with compact template hashes, and this app expands them back at search time, so every event stays indexed and searchable.

Compact events and their template records come from the Receiver, the Log10x engine running beside a log forwarder such as Fluent Bit or Fluentd; [deploying the Receiver](https://doc.log10x.com/apps/receiver/deploy/) is described in the Log10x documentation.

In compact mode every event of a source reaches Splunk and is indexed. The Receiver's rate regulator ships with no budget, so a burst reaches Splunk whole unless an operator sets one; with budgets keyed by sourcetype, a security sourcetype with no row in a cap file that has no `*` row, with `rateReceiverAbsoluteCap` unset as shipped, or with a cap of 0, is never capped (see [Security Sources](https://github.com/log-10x/splunk-app/blob/main/README.md#security-sources) in the repository README). Outside Kubernetes, [Budgets by Splunk Sourcetype](#budgets-by-splunk-sourcetype) keys the budgets by sourcetype. As shipped, compact events are indexed under the sourcetype they arrive with, `tenx_encoded`. A security source with a field profile on its Receiver is indexed under its original sourcetype once an operator adds the props line `TRANSFORMS-tenx_type = tenx-original-sourcetype` where its events are parsed; the app ships the transform and does not set the line (step 3 of [Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)). A security source can be compact: [Detections on Compact Events](#detections-on-compact-events) gives 87 Windows Security detections of Splunk's security_content measured on compact events, run as typed or compiled. [Sources and Routes](#sources-and-routes) lists those whose add-on fields and data models were checked against the same events indexed raw. [Where the Receiver Runs](#where-the-receiver-runs) covers sources with index-time masks, filters or index routing.

## Table of Contents

- [Overview](#overview)
- [Splunk Licence Terms](#splunk-licence-terms)
- [Architecture](#architecture)
- [Where the Receiver Runs](#where-the-receiver-runs)
- [Budgets by Splunk Sourcetype](#budgets-by-splunk-sourcetype)
- [Lines Over a Budget in a Raw Table or a Federated Dataset](#lines-over-a-budget-in-a-raw-table-or-a-federated-dataset)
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

10x compacts each event before Splunk indexes it, and this app expands it back at search time. Under ingest and activity-based pricing, Splunk counts the compact events and the template records. Under workload pricing, the budget per service in the Receiver's [rate regulator](https://doc.log10x.com/run/receive/rate/) is the setup, and the sources compacted are those with a field profile, whose scheduled searches on the attached fields run as typed (see [Search Cost on Compact Events](#search-cost-on-compact-events), and [Setup by Splunk Pricing Type](https://github.com/log-10x/splunk-app/blob/main/README.md#setup-by-splunk-pricing-type) in the repository README). The 10x Receiver sends each event as a compact event, the hash of its template and its variable values, and sends each template once as a template record:

1. **Templates**: the static text of a pattern, with placeholders for its variable values
2. **Compact events**: the template hash and the event's variable values

### What does the app do?

The app provides the infrastructure to:

1. **Receive** template definitions from the Receiver
2. **Store** parsed template data in a KV store for efficient lookup
3. **Expand** compact events back to their original form at search time
4. **Search** compact data by what the lines say: the `tx` macro in front of an ordinary search, and classic dashboards unchanged

### How Each Source Is Searched

- **Scheduled detections, data models and field searches.** A source with a field profile (see
  [Sources and Routes](#sources-and-routes)), indexed under its original sourcetype (see
  [Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)), takes
  these searches as typed, without `tx`: they read the attached fields, and on the measured sets they
  returned the raw index's results and scanned no more events than on it (see
  [Sources with a Field Profile, Searched as Typed](#sources-with-a-field-profile-searched-as-typed),
  [Measured at 559,673 Events](#measured-at-559673-events-on-splunk-cloud-platform) and
  [Events Scanned](#events-scanned)). Of 87 Windows Security detections of Splunk's security_content,
  run as typed on compact events, 85 returned the raw index's rows with the wide field list and 24 with
  the shipped one. The Compile Scheduled Searches pass decides from the compile alone: it compiled the
  72 detections whose leading search reads the `wineventlog_security` macro and left the 15 `tstats`
  detections as typed, and after it 86 returned the raw index's rows with the wide list and 76 with the
  shipped one (see [Detections on Compact Events](#detections-on-compact-events) and
  [Detections Compiled in One Pass](#detections-compiled-in-one-pass)). Written through `tx`, a field search
  reads every compact event in range: in one run on Splunk Cloud Platform 10.8.0.2 that also read the
  bytes of each job ([Events Scanned](#events-scanned)), `EventCode=4670` over the 559,673 classic
  Windows events took 415.1 s through `tx`, 0.7 s typed and 1.3 s on raw, reading 112,621,574 bytes
  through `tx`, 568,576 typed and 2,244,064 on raw.
- **Free-text search.** `tx` in front of the words, on any source, and for the fields a profile does
  not attach. `tx` expands the events its prefilter selects, the events of the templates that carry a
  word (see [Free-Text Search Through `tx`](#free-text-search-through-tx-on-any-source)).
- **A keyword typed without `tx`.** On a source indexed under its original sourcetype, a search on
  the attached fields and a data-model search return what raw returns, as in the first bullet, and a
  keyword typed without `tx` returns only the events where the word is a value: a word of the
  template is not in the index. The search runs under the raw sourcetype's name and returns those
  events with no message. Free-text search on these sources goes through `tx`. The search report
  ([Which Searches Change When a Source Moves](#which-searches-change-when-a-source-moves)) gives
  `needs tx` to each saved search, alert and dashboard panel over the moved sources whose search
  terms contain a word, with the search rewritten. A field search takes `needs tx` too, unless the
  report is given the fields the Receiver attaches to every compact event of each sourcetype: a
  search that reads only those fields then takes `runs as typed`. A search typed in the search bar
  runs as written.
- **Field and tag searches on a source without a profile.** Through `tx`, a field comparison, a tag
  or a `stats` expands every compact event in range, and so does a compiled alert with no keyword (see
  [Field and Tag Searches Through `tx` on a Source Without a Field Profile](#field-and-tag-searches-through-tx-on-a-source-without-a-field-profile)).
  The field profile, with the original sourcetype, is the setup under which they run as typed.
- **Index size of the profile,** measured for the Windows Security XML profile in hot buckets. Its
  attached fields added no licence bytes and added index size. On Splunk Cloud Platform 10.8.0.2, in the second run of
  [Indexing CPU and Index Size](#indexing-cpu-and-index-size), the 8,311 Windows Security events took
  2.508 MB of hot buckets raw, 3.762 MB with the shipped profile and 1.977 MB with the profile without
  five entries that no Authentication, Change or Endpoint.Processes field read; without those
  entries, a search by `ObjectName` on 4663 events takes `tx`. In hot buckets on the same stack, the
  other profiles took: classic Windows, 559,673 events, 78.2 MB against 95.4 MB raw; FortiGate traffic,
  1,120,630 events, 214.1 MB against 137.1 MB; application logs, 197,430 lines, 15.0 MB against
  26.7 MB; and the copied Windows XML set, 199,464 events, 44.3 MB against 23.6 MB (see
  [Indexing CPU and Index Size](#indexing-cpu-and-index-size)). On Splunk Enterprise 10.6.2.5, in warm
  buckets, the classic Windows set replayed to 13,432,152 events took 1,753.1 MB compact against
  2,055.0 MB raw, FortiGate traffic replayed to 26,895,120 events 4,376.8 MB against 2,870.9 MB, and
  the copied Windows XML set 52.7 MB with the shipped profile and 54.7 MB with the wide field list
  against 26.0 MB raw.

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
included, and Splunk counts template records like any other data; every figure in
[Measured Licence Reduction by Source](#measured-licence-reduction-by-source) includes them.
Compaction fits steady, high-volume sources, where the count of templates levels off. On a small
or highly varied source, where new templates keep arriving, the template records take a larger
share of what Splunk counts.

### Measured Licence Reduction by Source

In the first two rows the Receiver compacts each set with the five arguments of
[Receiver-side configuration](https://github.com/log-10x/splunk-app/blob/main/README.md#receiver-side-configuration),
and Splunk indexes the compact events beside the same events sent raw. The third row is the
published benchmark run: the 10x engine 1.1.139 wrote the compact events to files with lines of
one event grouped, and a Universal Forwarder read them. In the four rows after it, Receiver 1.1.183
compacts public data sets with the source's field profile (see
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)). The
classic Windows set and the FortiGate traffic set were indexed raw and compact on the Splunk Cloud
Platform stack, and their bytes are those Splunk's `license_usage.log` counted. The other two sets
were not indexed on a stack, and
their bytes are counted on the event text sent to the HTTP Event Collector, the text Splunk indexes
as `_raw`. The last two rows are the same classic Windows and FortiGate traffic sets replayed 24
times, each replay moved by whole days and given host names of its own, and indexed raw and compact
on Splunk Enterprise 10.6.2.5 on one machine with 16 vCPU and 64 GB of memory; their bytes are those
`license_usage.log` counted (see
[Measured at 40,327,272 Events per Side](#measured-at-40327272-events-per-side-on-splunk-enterprise)).
Each row gives the reduction
against the raw events of the compact events plus one send of every template record. What each
further Receiver start adds is in [Template Records at Each Receiver Start](#template-records-at-each-receiver-start).

| Source | Events | Raw bytes | Compact event bytes | Template records | Reduction, template records counted | Receiver, app, Splunk | How the bytes were counted |
|---|---:|---:|---:|---:|---:|---|---|
| Windows Security in XML (`XmlWinEventLog`), five hosts | 8,311 | 10,744,067 | 1,983,272 | 1,880 records, 2,404,772 bytes | 59.2% | Receiver 1.1.183, app 1.3.5, Splunk Cloud Platform 10.8.0.2 | The event text sent to the HTTP Event Collector, which Splunk indexes as `_raw`; 8,311 of 8,311 events indexed on each side, every compact event expanded through `tx` |
| OpenTelemetry demo application logs (Kubernetes JSON) | 197,430 | 214,841,731 | 74,802,265 | 3,364 records, 2,889,931 bytes | 63.8% | Receiver 1.1.183, app 1.3.5, Splunk Cloud Platform 10.8.0.2 | As above; 197,430 of 197,430 events indexed on each side, every compact event expanded through `tx` |
| OpenTelemetry demo application logs, through a Universal Forwarder | 197,430 lines in 157,228 events | 214,841,731 | 74,338,244 | 2,988 records, 3,194,224 bytes | 63.9% | Engine 1.1.139, app 1.1.5, Splunk Enterprise 10.4.3 | Splunk's `license_usage.log`, `type=Usage` lines by index ([log-10x/benchmarks](https://github.com/log-10x/benchmarks/tree/main/splunk-license), `results-2026-10-10`) |
| Windows Security as classic text (`WinEventLog:Security`), Boss of the SOC v1: 26.5 hours of 1,757 hosts | 559,673 | 599,999,157 | 112,621,574 | 1,096 records, 1,383,969 bytes | 81.0% | Receiver 1.1.183 with the `windows-security-classic` profile, Splunk Cloud Platform 10.8.0.2 | Splunk's `license_usage.log`, by index; raw and compact indexed under `WinEventLog`, 559,673 of 559,673 events on each side, every compact event expanded through `tx` with none refused; the bytes counted from the event text sent are the same ([Measured at 559,673 Events](#measured-at-559673-events-on-splunk-cloud-platform)) |
| Windows Security in XML (`XmlWinEventLog:Security`), Splunk attack_data `redline-local-state-security-xml.log`: 30 minutes of one host, 97% of them event 4663 | 249,867 | 308,403,618 | 55,103,188 | 22,320 records, 27,797,954 bytes | 73.1% | Receiver 1.1.183 with the `windows-security-xml` profile; not indexed | The event text sent to the HTTP Event Collector, counted on the payload; every compact event expanded offline with the app's template parsing and equal to its raw event |
| FortiGate traffic (`fortigate_traffic`), Boss of the SOC v1: 53.8 hours of one firewall | 1,120,630 | 599,999,785 | 260,454,097 | 389 records, 183,743 bytes | 56.6% | Receiver 1.1.183 with the `fortigate` profile, Splunk Cloud Platform 10.8.0.2 | Splunk's `license_usage.log`, by index; raw and compact indexed under `fortigate_traffic`, 1,120,630 of 1,120,630 events on each side, every compact event expanded through `tx` with none refused; the bytes counted from the event text sent are the same ([Measured at 1,120,630 FortiGate Events](#measured-at-1120630-fortigate-events-on-splunk-cloud-platform)) |
| FortiGate UTM (`fortigate_utm`), Boss of the SOC v1: the whole export, 28 days of one firewall | 257,477 | 148,252,772 | 49,877,767 | 3,202 records, 1,859,956 bytes | 65.1% | Receiver 1.1.183 with the `fortigate` profile; not indexed | As in the attack_data row; 34 events sent as text, counted at their full size |
| Windows Security as classic text, Boss of the SOC v1, replayed 24 times: 42,168 hosts | 13,432,152 | 14,399,979,768 | 2,697,733,317 | 1,834 records, 2,333,796 bytes | 81.25% | Receiver 1.1.183 with the `windows-security-classic` profile, Splunk Enterprise 10.6.2.5 | Splunk's `license_usage.log`, by index, equal to the bytes of text sent: the compact events, and in `tenx_dml` one send of each distinct template record of the 24 Receiver runs, 2,517,539 bytes for this row and the next; raw and compact indexed under `WinEventLog`, 13,432,152 of 13,432,152 events on each side, every compact event expanded offline and equal to its raw event before the load |
| FortiGate traffic, Boss of the SOC v1, replayed 24 times | 26,895,120 | 14,399,994,840 | 6,250,898,328 | 389 records, 183,743 bytes | 56.59% | Receiver 1.1.183 with the `fortigate` profile, Splunk Enterprise 10.6.2.5 | As in the row above; indexed under `fortigate_traffic`, 26,895,120 of 26,895,120 events on each side |

The figures are those of the release named in each row; Receiver 1.1.183 loads a security
symbol library beside its default one. On the raw side, the text sent to the HTTP Event Collector
and what `license_usage.log` counted for the same OpenTelemetry lines are the same 214,841,731
bytes. Without the template records, the compact events are 81.5% smaller than raw on the
8,311-event Windows set and 65.2% smaller on the application logs. On 199,464 events made of that
Windows set copied 24 times, the Receiver gave the same compact text, 48,089,024 bytes, with its
Windows XML field profile and without it; the fields a profile attaches are indexed fields and add
no licence bytes (see [What Splunk Counts](#what-splunk-counts)). With the wide field list of
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype) the same
199,464 events gave 48,772,232 bytes of event text, with 504 events sent as their own text: each is
an event 4720 whose `UserAccountControl` value, a field of that list, contains a line break.

In the two replayed rows, each of the 24 replays went through its own Receiver run, and those runs
wrote 29,398 template records for the classic Windows set and 9,336 for FortiGate traffic. One copy
of each distinct record, 1,834 and 389, was sent to the `tenx_dml` index, where `license_usage.log`
counted 2,517,539 bytes for the two sets. Each row counts that one send, as the other rows do; the
cost of each further start is in [Template Records at Each Receiver Start](#template-records-at-each-receiver-start).

#### Template Records at Each Receiver Start

A Receiver sends each template once, the first time it sees it after it starts, so each start adds
the template records of the templates its events use, once. That cost is counted in bytes per
Receiver start per source, and grows with the number of distinct templates the events after the
start use, not with the number of events. As a share of a day of the source through one Receiver,
each start costs:

points of reduction per start = 100 × T / V, with T the template record bytes a start sends and V
the raw bytes of that source through that Receiver in a day (GB here is 10^9 bytes).

The day columns take T as the template record bytes each set produced. The "On the set" column is
the same formula with V the raw bytes of the set itself, so it reads that set's size, not a day:

| Source | Set | T: template records each start sends | On the set: points per start, and the reduction with one more start | Points per start at 1 GB a day | At 10 GB a day | At 100 GB a day |
|---|---|---:|---|---:|---:|---:|
| Windows Security in XML, five hosts | 8,311 events, 10,744,067 raw bytes | 1,880 records, 2,404,772 bytes | 22.4 points: 59.2% to 36.8% | 0.24 | 0.024 | 0.0024 |
| OpenTelemetry demo application logs | 197,430 events, 214,841,731 raw bytes | 3,364 records, 2,889,931 bytes | 1.3 points: 63.8% to 62.5% | 0.29 | 0.029 | 0.0029 |
| Windows Security as classic text, Boss of the SOC v1 | 559,673 events, 599,999,157 raw bytes | 1,096 records, 1,383,969 bytes | 0.23 points: 81.0% to 80.8% | 0.14 | 0.014 | 0.0014 |
| FortiGate traffic, Boss of the SOC v1 | 1,120,630 events, 599,999,785 raw bytes | 389 records, 183,743 bytes | 0.03 points: 56.6% to 56.5% | 0.018 | 0.0018 | 0.0002 |
| FortiGate UTM, Boss of the SOC v1 | 257,477 events, 148,252,772 raw bytes | 3,202 records, 1,859,956 bytes | 1.25 points: 65.1% to 63.8% | 0.19 | 0.019 | 0.0019 |
| Windows Security in XML, attack_data: 30 minutes of one host | 249,867 events, 308,403,618 raw bytes | 22,320 records, 27,797,954 bytes in 30 minutes, still rising | 9.0 points: 73.1% to 64.1% | No day figure: T grows through the set | | |

A day column is exact where the count of a source's templates levels off, so that each start sends
the same T; where templates keep arriving, a start sends the templates of what the source writes
after it, and T over a day is larger than the set's. The counts by events below show how four of the
sets behaved. The five-host Windows XML set has one template in every 4.4 events, and growth was
not measured on it or on the application log set. On the attack_data set the count rises through its
30 minutes, so the table gives no day figure for it: T over a day of that host is at least
27,797,954 bytes, and how much more was not measured.

The count of templates by events, measured with Receiver 1.1.183, each template counted from the
first event that uses it, in the order the source wrote its events. The share column is the cost of
one more start on that many events:

| Source | Events | Template records | Template record bytes as a share of raw bytes | Reduction, template records counted |
|---|---:|---:|---:|---:|
| Windows Security as classic text, Boss of the SOC v1 | 10,000 | 154 | 2.0% | 79.3% |
| | 100,000 | 453 | 0.56% | 80.7% |
| | 300,000 | 811 | 0.33% | 80.9% |
| | 559,673 | 1,096 | 0.23% | 81.0% |
| Windows Security in XML, attack_data | 10,000 | 362 | 3.6% | 78.9% |
| | 30,000 | 1,959 | 6.4% | 76.1% |
| | 100,000 | 7,850 | 7.8% | 74.8% |
| | 249,867 | 22,320 | 9.0% | 73.1% |
| FortiGate traffic, Boss of the SOC v1 | 10,000 | 266 | 2.3% | 54.3% |
| | 100,000 | 383 | 0.34% | 56.2% |
| | 300,000 | 389 | 0.11% | 56.5% |
| | 1,120,630 | 389 | 0.03% | 56.6% |
| FortiGate UTM, Boss of the SOC v1 | 30,000 | 89 | 0.29% | 66.4% |
| | 100,000 | 3,174 | 3.2% | 63.2% |
| | 257,477 | 3,202 | 1.25% | 65.1% |

On the FortiGate traffic set the count of templates levels off: 389 templates from 300,000 events
to the last of its 1,120,630. On the classic Windows set new templates keep arriving through the
26.5 hours, more slowly than events, and their share of the raw bytes falls from 2.0% at 10,000
events to 0.23% at 559,673. On the attack_data XML set the count does not level off. The Receiver
splits the object path that each 4663 event names, a file or a registry key, at each backslash, and
every segment that is a word of its symbol library becomes template text, so each new path of known
words makes a new template; a source whose events carry file or registry paths keeps producing
templates. Such a source should expect what this set shows: template records at 9.0% of the raw bytes
of its 249,867 events, the count still rising at the end, and each Receiver start sending them again. On the FortiGate UTM set the count stays at 89 templates for the first 30,000
events; 3,004 of its 3,202 templates belong to web filter events, most of them from a web scan in
the data whose requested URLs are template text.

By this measure a poor fit is a source whose events name many distinct paths, URLs or other
open-ended values that become template text: its templates keep arriving, and each Receiver start
sends the ones its events use again. A source with a steady set of event shapes, such as the
FortiGate traffic set, is the fit. The estimate in the repository README
([Estimate the Saving on Existing Splunk Data](https://github.com/log-10x/splunk-app/blob/main/README.md#estimate-the-saving-on-existing-splunk-data))
runs the 10x engine on a sample of the events already in Splunk; whether a source's templates level
off shows only over a full day of it. For that, send one full day of the source through one
Receiver and read three figures: the reduction of the event text by index and source type on the
Overview page, which leaves template records out; the bytes of the `tenx_dml` index, where the
template records arrive, in `license_usage.log`; and the count of template records by hour in
`tenx_dml`, which shows whether new templates stop arriving. Each further Receiver start adds up
to that day's template record bytes again.

On the Splunk Cloud Platform 10.8.0.2 trial, at the end of the measurements in this README, the
`tenx_dml` index contained 20,638 template records, 20,625,332 bytes before compression and 4.5 MB on disk
in hot buckets, for 6,753 templates in the template store.

These are measured public and lab sets, and none of them comes from a production estate.

---

## Splunk Licence Terms

Splunk's ingest-based subscription is sized by the daily volume of uncompressed data indexed, and the
ingest counter of activity-based pricing draws down for "each GB of uncompressed data indexed". In
`license_usage.log`, a compact event counted as its compact text, a template record as its whole
text, and the fields the Receiver attaches as no bytes, through the HTTP Event Collector and in relay
lines parsed on the indexer ([What Splunk Counts](#what-splunk-counts)). Splunk has not reviewed this approach. Splunk indexes
compact events and template records as it indexes any other event, and its `license_usage.log`
records both. On Splunk Enterprise 10.4.3, the
OpenTelemetry demo's 197,430 lines through a Universal Forwarder were counted as 74,338,244 bytes of
compact events, their exact text, and 3,194,224 bytes of 2,988 template records, against 214,841,731
bytes for the same lines raw ([What Splunk Counts](#what-splunk-counts) lists each kind of event).
The app writes no event into any index: its template store, word cache and load state are KV store
collections, and its replay macros and compiled alerts are configuration. This README states what
Splunk indexes and counts, and gives no opinion on Splunk's licence terms; a question about a Splunk
contract goes to Splunk.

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
| `tx` | Written in front of a search: searches compact events by what the original lines say, with the search-time fields of their original sourcetype (see Usage and [Fields of the Original Sourcetype](#fields-of-the-original-sourcetype)) |
| `tenx-events` | Where the compact events are: the index and sourcetype `tx` and the dashboards read |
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

Five saved searches run on a schedule, on the search head, as the app's scheduled searches, and Keep
Template Answers, which ships unscheduled, runs on its schedule once it is scheduled. The
"Measured" column gives the scheduler's run time per run on the Splunk Cloud trial of
[Search Cost on Compact Events](#search-cost-on-compact-events), from the runs that
`index=_internal sourcetype=scheduler` logged in the 24 hours to 2026-12-10 20:34 UTC, with 604,669
compact events indexed in the previous 7 days, 5,244 templates and the compiled alerts of that
measurement: the median and the longest, and the number of runs logged. The runs a schedule gives
are in the "Schedule" column and in the count below the next table.

| Saved search | Schedule | What it reads and does | Grows with | Measured |
|--------------|----------|------------------------|------------|----------|
| Consume KV | every 5 minutes | `\| makeresults` starts the alert action `tenx_dml_to_kv`, which reads the template records indexed since the last one it stored and stores each in the KV store when its text gives its template hash. A longer interval delays new templates and skips none | New template records since the last run | The search 0.01 s; the alert action 0.73 s, longest 3.92 s; 202 runs logged |
| Recompile Compiled Alerts | every 15 minutes, after a Consume KV run that stores a new template, and after a field replay that changes what the search rewrite chooses for an index | Runs `tenxrecompile skip_unchanged=true`. A check first: the list of compiled alerts, three records of the KV store collection `tenx_kv_state` (the last full pass, the Consume KV checkpoint, and when Consume KV last wrote a template), and the macros, event types or tags when an alert's search can name them. When no template was written since the last full pass started, and the alerts, the app's settings and field replay units, those definitions and the app version give the digest that pass recorded, it stops there. Otherwise, and when an alert has a subsearch or the last full pass is a day old, it compiles each alert made on the Alerts page again so it picks up new templates: one search over every template record for each distinct word of the alerts, read once in the pass, except a word whose `tx` kept answer is complete, which takes that answer and the records stored in the last day, read once in the pass. Rewrites an alert only when its compiled form changed | The check: compiled alerts. A full pass: compiled alerts, their words, and stored templates | 3.82 s, longest 5.07 s; 68 full passes logged |
| Rebuild Field Replay | every hour | Runs `tenxreplay`. A check first, on every run: one `tstats` by index, host, source, sourcetype and `tenx_sourcetype` over the compact events indexed in the last 7 days, of any event date; a read of the newest event of each sender, one search for each group of up to 200 senders whose newest events fall within one minute, over those seconds alone; a `walklex` over the lexicons of the buckets of the compact indexes that hold events of the last 7 days, the whole lexicon of each such bucket (Splunk reads the lexicon of a bucket with a merged lexicon or a single tsidx file); and REST reads of the configuration and of the templates stored since the last sample. When these give the digest the last rebuild recorded, it stops there. Otherwise, and on its first run of each day, it rebuilds: a sample of up to 100,000 recent compact events of each original sourcetype and index not sampled before (or the events of the templates stored since, when they are at most 500); two `tstats dc()` per 400 indexed field names, one overall and one by `tenx_sourcetype`, over the compact events indexed since the last recorded count, from one hour before it, for the names an earlier count recorded, and over those indexed in the last 7 days for a name new to the record, such as one the `walklex` finds; one `tstats` over all time of the events of an original sourcetype the replay does not cover yet, or that no rebuild has seen for `replay_expire_days` days; a test of every rule on made-up events; and the writes of the replay macros and of the names counted. When no count is recorded for the current `tenx-events` definition, the rebuild instead runs the `walklex` over every bucket of the compact indexes and counts every name over every compact event of all time; `\| tenxreplay full=true`, run by hand, does the same and drops the names no compact event carries any longer. On a new install, until one rebuild over compact events of every index time completes, the check and the rebuild read compact events of every index time, not the last 7 days | The check: compact events of the last 7 days, senders, and the buckets that hold events of the last 7 days. The rebuild: compact events of the last 7 days and those indexed since the last recorded count | 15.32 s, longest 34.01 s; 17 runs logged |
| Rebuild Field Replay When New | every 5 minutes | Runs `tenxreplay` as one `tstats` over the compact events indexed in the last ten minutes, and rebuilds only for an original sourcetype, or a sourcetype with a source, host or index, the replay does not cover yet. The rebuild reads the compact events indexed in the last 7 days and counts the indexed field names as the hourly rebuild does. On a new install, until one rebuild over compact events of every index time completes, each run runs that rebuild; once it has completed, a run with nothing new to cover reads only the ten minutes | Compact events of the last ten minutes; a rebuild, as the hourly one | 0.69 s, longest 1.84 s; 201 runs logged |
| Template Store Integrity | daily at 04:23 | One search over every template record in `index=tenx_dml sourcetype=tenx_dml_raw_json` of all time, with every stored template appended by `inputlookup tenx-dml-lookup`; by template hash, it compares the MD5 of each stored `pattern` with the MD5 of each indexed template text and returns a row for each finding listed in [Template Store Integrity](#template-store-integrity). It writes nothing to the store, and as an alert it triggers when a run returns a row | Template records in `tenx_dml`, and stored templates | Not measured |
| Keep Template Answers | every 15 minutes once scheduled; ships unscheduled | Runs `tenxdictwarm`. One search of `_audit` for the searches of the last 20 minutes whose text contains `tx`, at most 5,000 distinct texts, reads and writes of the `tenx_dict_cache` collection and of the list of words searched in the last 7 days in `tenx_dict_warm`, both of which only admin and sc_admin read. Then, for the words of those searches and the words searched in the last 7 days, at most 1,000, the most recent first, in groups of 50: a word whose kept answer had its last full read under 24 hours ago reads only the template store records Consume KV wrote in the hours since that answer, from the KV store when they are at most 5,000, otherwise with one `inputlookup` of those hours; the words without a kept answer, or whose last full read is 24 hours old, take one `\| inputlookup tenx-dml-lookup` over every stored template for each group of up to 50. Each searched word is therefore in one read of the whole template store a day | Distinct searched words, at most 1,000; stored templates for each word's daily read | Jobs per run below |

Jobs per run of the five searches that run more than once a day when scheduled, on Splunk Cloud Platform 10.8.0.2:
each saved search dispatched once, the jobs it started read from `_audit`, and its runs counted from the scheduler
from 2026-12-11 04:26:55 to 12:10:42 UTC, 7.73 hours, with Keep Template Answers scheduled:

| Saved search | Jobs one run started | Events scanned by those jobs | Runs logged in the 7.73 hours |
|---|---:|---:|---:|
| Consume KV | 3 | 0 | 92 |
| Recompile Compiled Alerts | 1 | 0 | 31 |
| Rebuild Field Replay | 23 | 8,250,766 | 8 |
| Rebuild Field Replay When New | 2 | 0 | 93 |
| Keep Template Answers | 2 | 0 | 30 |

The Rebuild Field Replay run rebuilt the replay. Its 23 jobs were four `tstats` counts, three of
which scanned 2,482,402 events each; ten event searches, one of which scanned 791,659 events; a
`walklex`; four `tstats dc()`; and three `makeresults` tests of the rules. That run read the
lexicons of every bucket and counted the indexed field names over every compact event, as a rebuild
does when no count is recorded for the current `tenx-events`; a later rebuild reads the lexicons of
the buckets that hold events of the last 7 days and counts the names over the compact events indexed
since the last recorded count. With Keep Template Answers unscheduled, as it ships, the schedules
give 697 runs a day: 288 each for Consume KV and Rebuild Field Replay When New, 96 for Recompile
Compiled Alerts, 24 for Rebuild Field Replay and 1 for Template Store Integrity.

On a one-node Splunk Enterprise 10.6.2.5 with 13,442,424 compact events in two indexes, 4,477,384
classic Windows events and 8,965,040 FortiGate traffic events, all indexed the same day,
`| tenxreplay full=true` took 168.51 s, a rebuild that counted the names over the compact events
indexed since the last recorded count took 144.47 s, and a scheduled Rebuild Field Replay run that
found nothing changed took 128.39 s. That last run started 288 jobs: 285 searches that read the
newest events of the senders and scanned 13,422 events between them, one `tstats` over the
13,442,424 events, and a `walklex`. The three runs wrote the same replay macros.

Three more run only by hand: **Backfill KV**, the same template load from the start of the index after the KV store was emptied or restored; **Template Store Gap**, which counts the template hashes indexed against those stored, as the Health page does; and **Template Store Writes**, which lists who wrote to the template store. Template Store Writes and Template Store Integrity are described in [Template Store Integrity](#template-store-integrity). **Compile Scheduled Searches** ships unscheduled; once scheduled, it compiles the scheduled saved searches of every app for compact events (see [SAVE_TIME_ALERTS.md](https://github.com/log-10x/splunk-app/blob/main/SAVE_TIME_ALERTS.md#compiling-every-scheduled-search)). The app's saved searches, those on a schedule and those run by hand, are read by the admin and sc_admin roles alone (`metadata/default.meta`).

The Overview and Health pages and the field replay searches read the `tenx-events` macro; naming the compact index there (Installation step 6) sets what they read.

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
line is in the template. The table gives what each rule did on a one-node Splunk Cloud Platform
10.8.0.2 trial with the app at 1.3.5, on 202 Windows Security XML events sent to the HTTP Event
Collector event endpoint. The raw events were sent under a sourcetype that carried the rule. The
same events compact, from Receiver 1.1.183 with the `windows-security-xml` profile, were sent in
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

These were checked with Receiver 1.1.183 and Fluent Bit 5.1.5 on a Kafka application log (`app_kafka`)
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

**What was checked.** Receiver 1.1.183 ran between two Fluent Bit 5.1.5 processes with these blocks,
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

## Installation

### Prerequisites

- Splunk Enterprise 9.4 through 10.6, or Splunk Cloud Platform (checked on 10.7 and 10.8; see [Splunk Cloud Platform](#splunk-cloud-platform))
- Splunk's own Python 3: the app's scripts set `python.required = 3.13`, which Splunk 10.2 and later read, and `python.version = python3`, which Splunk 10.1 and earlier read (`default/app.conf`, `commands.conf`, `restmap.conf` and `alert_actions.conf`)
- The 10x Receiver at release 1.1.181 through 1.1.183 (see [Template Store Integrity](#template-store-integrity))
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

3. **Restart Splunk:**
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
   Every `tx` search, the Overview and Health pages and the field replay searches start from this
   macro, so it decides which indexes they read. See
   [Pointing the Pages at Your Compact Events](#pointing-the-pages-at-your-compact-events).

7. **Load templates already indexed:** run the backfill search once, see
   [Loading Templates Indexed Earlier](#loading-templates-indexed-earlier).

### Upgrading

Install the new package over the installed app with the command of step 2, then restart Splunk so
Splunk Web serves the new dashboard script. The app keeps its local settings: the `tenx-events`
macro, saved search schedules and the template collection. The app and the Receiver can be
upgraded in either order.

The first run of Consume KV after an upgrade reads every template record in the index again and
checks each stored text against its hash (see [Template Store Integrity](#template-store-integrity)).

Where the app is uninstalled and the new package then installed, the way an uploaded app was
replaced on a Splunk Cloud Platform trial stack, Splunk removes the app's KV collections and local
settings with the app, and the template records stay in the template index. The first run of
Consume KV after the install stores them again: on a Splunk Cloud Platform 10.8.0.2 trial that
run, seven minutes after the install, read the 14,743 template records in the index and stored
7,325 templates in 9.7 seconds. Until that run, `tx` returns compact events as indexed. Set the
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

Checked on Splunk Cloud Platform 10.8.0.2 with app 1.3.5 and Receiver 1.1.183, on the 8,311 Windows
Security events in XML of [Measured Licence Reduction by Source](#measured-licence-reduction-by-source),
read from a file through Fluent Bit's `tail` input and the same events sent raw to the HTTP Event
Collector: 8,311 of 8,311 re-expanded events equal a raw event in `_time`, host, source and
sourcetype, and in text with LF line ends and a final LF (7,652 of them had CR LF line ends in the
file). Splunk counted 10,744,702 bytes for the re-expanded events against 10,744,067 for the same
events indexed raw; the 635 more are those line ends.

The search's `tx` step was also measured at a larger size. On one Splunk Enterprise 10.6.2.5 machine
with 16 vCPU, a `tx` search with no narrowing word over a bounded slice of each
replayed set expanded every event: 1,120,630 FortiGate traffic events (599,999,785 bytes of raw text)
in 164.2 s with 190.25 splunkd CPU-s, 0.147 ms per event, and 559,673 classic Windows events
(599,999,157 bytes) in 146.7 s with 165.69 splunkd CPU-s, 0.262 ms per event (see
[Measured at 40,327,272 Events per Side](#measured-at-40327272-events-per-side-on-splunk-enterprise)).
The `collect` step was measured on the 8,311 events above.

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

**Receiver releases.** Receiver releases 1.0.23 through 1.1.183 compute the template hash with the
same function and encoding, and the app supports Receiver 1.1.181 through 1.1.183. On Splunk Cloud
Platform 10.8.0.2, the hash Consume KV computes equals the Receiver's on 9,004 of 9,004 indexed
template records and 5,244 of 5,244 stored ones, written by Receiver 1.1.183. The two hashes are
also equal on the 9,089 records in Receiver 1.1.183's own output files, on 4,062 records written by
Receiver 1.1.150 and on 19 written by Receiver 1.1.89.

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
index. On Splunk Cloud Platform 10.8.0.2 it lists each batch write of Consume KV under the user that
ran it, with status 200. The report reads the last seven days by default; set the time range to the
audit period, within the retention of those two indexes.

**What to back up.** The `tenx_dml` index, kept as described in
[Keeping History Readable](#keeping-history-readable), and the `tenx_dml` and `tenx_dml_refused`
KV store collections.

### Who Reads the Templates

As shipped, every role can read the template text in the `tenx_dml` collection and its lookup
`tenx-dml-lookup`. The `tenx_dml_refused` collection and its lookup `tenx-dml-refused-lookup`, which
keep the first 2,000 characters of each text Consume KV left out, are read by the admin and sc_admin
roles alone (`metadata/default.meta`). The two lookups are shared with every app, and `tenx_dml`
reaches the indexers in the knowledge bundle (`default/collections.conf`). A template record does not
name the index of its compact events, so a role that reads the collection reads the templates of every
compact index, those of indexes the role cannot search included. The template records in the `tenx_dml`
index carry the same text and are read by the roles that search that index.

`tx`, the search rewrite and the Health page read the templates with the rights of the user who runs
them, so a role needs read access to `tenx_dml` and `tenx-dml-lookup` to expand compact events. To keep the
templates to named roles, add these stanzas to `metadata/local.meta` of the app on each search head
(through the deployer for a search head cluster), with the roles that search every compact index in
place of `<role>`, and restart Splunk:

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

On Splunk Cloud Platform 10.8.0.2, with the access as shipped, a user with only the `user` role read
all 7,325 stored templates through `| inputlookup tenx-dml-lookup` while a search of the compact index
returned that user no event. With read on `tenx_dml` and `tenx-dml-lookup` limited to admin and
sc_admin through the REST path, the same user's `| inputlookup tenx-dml-lookup` and `tx` search each
ended with an error (`Could not construct lookup 'tenx-dml-lookup ...'` for `tx`), and the `tx` search
of sc_admin returned the same count as before.

On Splunk Enterprise 10.6.2.5, one node with 16 vCPU, with app 1.3.15 installed over 1.3.14 and the
access as shipped, a user with only the `user` role read the template lookup, 1,674 rows, and was
refused `tenx-dml-refused-lookup`, which admin read. Over all time on an index of 13.4 million compact
events, ``index=<index> `tx` | stats count`` returned that user the same count as admin. The app's
saved searches were not listed to that user and could not be dispatched (HTTP 404), and of the 25
panel searches of the app's dashboards the user ran 23 and was refused the 2 that read admin-only
objects.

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

Security sources with a field profile take this mode. An add-on keys its event types, tags and field rules on its
sourcetype, so its data models do not read compact events indexed as `tenx_encoded`. In this mode the
Receiver attaches the fields the add-on's models read, and the instances that parse the compact events
index each one under its original sourcetype. [Search Cost on Compact Events](#search-cost-on-compact-events)
lists the searches that then read the compact events without `tx`, and those that take it.
[Sources and Routes](#sources-and-routes) names the sources checked against
the same events indexed raw, with the results.

The setup is the same on Splunk Enterprise and Splunk Cloud Platform except for step 3.

**Step 1. Give the Receiver the source's field profile.** This needs the Receiver at release
1.1.183. Add the profile to the Receiver's arguments, such as `@run/fields/windows-security-xml.yaml`.
The image `log10x/edge-10x` ships eight profiles in `/etc/tenx/config/pipelines/run/fields/`:
`fortigate`, `kubernetes-json`, `stream-dns`, `stream-ip`, `stream-tcp`, `sysmon`,
`windows-security-classic` and `windows-security-xml`. The data models were checked against raw with
the two Windows Security profiles and the FortiGate profile.

For Windows Security XML, this repository also carries a wide field list,
[`profiles/windows-security-xml-wide.yaml`](https://github.com/log-10x/splunk-app/blob/main/profiles/windows-security-xml-wide.yaml):
the shipped profile's 42 entries and 88 more: the fields that the measured Windows Security detections
of Splunk's security_content read, `Channel`, `object_file_path` under the Windows add-on's name, the
fields of event 4798 and of the network events 5152 to 5159 that the add-on reads, among them
every field that [Fields the Add-on Reads from the XML Text](#fields-the-add-on-reads-from-the-xml-text)
writes from, the four `Subject` fields of event 1102, which the add-on reads from the event's
`UserData` element, the `System` elements and attributes that the add-on reads into fields of the same
name (`Level`, `EventRecordID`, `Version`, `Opcode`, `Guid`, `SystemTime`, `ActivityID`, `ThreadID`
and `UserID`), from which it gives `severity_id`, `RecordNumber`, `event_id` and `id`, and
`CommandLine`, `NewProcessId` and `ParentProcessName` under their own names as well as under the
names the shipped profile gives them. Mount it over the shipped profile's path and keep the same
argument, as in the detection runs of [Detections on Compact Events](#detections-on-compact-events):

```
docker run -d --name tenx-receiver --network container:<Fluent Bit container> \
  -v <repository>/profiles/windows-security-xml-wide.yaml:/etc/tenx/config/pipelines/run/fields/windows-security-xml.yaml:ro \
  log10x/edge-10x:1.1.183 \
  @run/input/forwarder/fluentbit @apps/receiver receiverOptimize true varMaxRecurIndexes 0 \
  timestampZone UTC timestampMaxPerObject 1 groupJoinLines false @run/fields/windows-security-xml.yaml
```

Measured with Receiver 1.1.183 and this list on the 382 events of the detection runs, each posted to
Fluent Bit's `http` input: the Receiver made 329 events compact and sent 53 as text, and each compact
event carries every one of the twelve `System` and original-name fields above that its raw event
carries, with the raw event's value.

For FortiGate, the repository carries a wide field list,
[`profiles/fortigate-wide.yaml`](https://github.com/log-10x/splunk-app/blob/main/profiles/fortigate-wide.yaml):
the shipped `fortigate` profile's 62 entries without `eventtype`, and 21 more: the keys of FortiGate
IPS and antivirus events that the shipped profile does not attach, and the further keys that the
Fortinet FortiGate add-on 1.6.10 reads on `fortigate_utm` events. Mount it over
`/etc/tenx/config/pipelines/run/fields/fortigate.yaml` and keep the argument `@run/fields/fortigate.yaml`.

Measured with Receiver 1.1.183 and this list on the 4,497 events of subtypes `ips` (4,488) and `virus`
(9) in the Boss of the SOC v1 `fgt_utm` export, read by Fluent Bit's `tail` input: the Receiver made
4,488 events compact and sent 9 `ips` events as text (see [Events Sent as Text](#events-sent-as-text)),
to which the filters of [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver) gave
`tenx_sourcetype` `fortigate_utm` from their text. Each compact event carries every key of the table
that its raw event carries, with the raw event's value, quotes removed:

| Key | Raw events carrying it | Compact events with it attached |
|---|---:|---:|
| `attack`, `attackid`, `severity`, `incidentserialno` | 4,488 | 4,479 |
| `ref` | 4,490 | 4,481 |
| `agent`, `analyticscksum`, `analyticssubmit`, `filename`, `quarskip` | 9 | 9 |
| `dtype`, `virus`, `virusid` | 2 | 2 |

Measured on Splunk Enterprise 10.6.2.5 with the Fortinet FortiGate add-on 1.6.10 and this list, on
the same 4,497 events indexed raw in one index and compact in another: searched as typed and through
`tx`, every compact event pairs with its raw event, and 0 paired events differ in `signature`,
`signature_id`, `severity`, `category`, `action`, `src`, `dest`, `user`, `vendor_product` and
`ids_type`. `| tstats count from datamodel=Intrusion_Detection by IDS_Attacks.signature` counts 4,488
events in 15 signatures on each index, with equal rows.

**Step 2. Send the attached fields and `tenx_sourcetype` as indexed fields.** On the route of
[Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver), use the Fluent Bit filters below. On
the file routes, behind a heavy forwarder or a Universal Forwarder, start the Receiver with
`compactFieldsForm text`, `compactFieldsKey meta` and `compactFieldsSeparator ::`, and
`[tenx-record-unwrap]` adds the fields to the event's indexed fields. A Universal Forwarder's compact
files carry attached fields only as relay lines (see
[Universal Forwarder Relay Lines](#universal-forwarder-relay-lines)), so leave out sources whose files
hold the compact text alone.

**Step 3. Add the props line where the compact events are parsed.** On Splunk Enterprise, add it to a
`local/props.conf` of the app on the indexers or the heavy forwarder that parse them:

```
[tenx_encoded]
TRANSFORMS-tenx_type = tenx-original-sourcetype
```

On Splunk Cloud Platform, set the same key through the REST API as a user with the sc_admin role: a
POST to `/servicesNS/nobody/tenx-for-splunk/configs/conf-props/tenx_encoded` with
`TRANSFORMS-tenx_type=tenx-original-sourcetype`, then a GET of `/services/configs/conf-props/_reload`
and `/services/configs/conf-transforms/_reload`. On the Splunk Cloud Platform checks in
[Sources and Routes](#sources-and-routes), each on a one-node trial stack, these calls went through
Splunk Web's REST proxy, the stack's address followed by `/en-US/splunkd/__raw` and the path, and the
key read back as set.

An event that carries `tenx_sourcetype` is then indexed under its first value, once the rules of
`tenx_encoded` have parsed it. Set `tenx_sourcetype` to the sourcetype the raw events are searched
under, after any rename the add-on makes while it parses them. To limit the rule to some sources, put
the line in a `[source::<source>]` or `[host::<host>]` stanza in place of `[tenx_encoded]`.

Turn it on only for sources whose Receiver attaches the fields that the add-on's event types and models
read; without them, an event can count in a model with those fields empty.

**Step 4. Check.** Over the compact index, `| tstats count where index=<compact index> by sourcetype`
counts the source's compact events under the original sourcetype, and
`| tstats count where index=<compact index> EventCode=* by EventCode` counts a Windows Security
field the profile attaches. Where the CIM macros that name each model's indexes, such as
`cim_Authentication_indexes`, list indexes, add the compact index to them.

**Keyword searches in this mode.** A search on the attached fields and a data-model search return
what raw returns. A keyword typed without `tx` returns only the events where the word is a value,
under the raw sourcetype's name and with no message, so free-text search on these sources goes
through `tx`. The search report gives `needs tx` to each saved search, alert and dashboard panel
whose search terms contain a word (see
[Which Searches Change When a Source Moves](#which-searches-change-when-a-source-moves)); a search
typed in the search bar runs as written.

`tx` and the dashboards find these events by `tenx_sourcetype` and expand them as before. A field
the Receiver attached and the expanded text also holds keeps the extracted values alone, once the
"Rebuild Field Replay" saved searches have run.

#### Detections on Compact Events

A security source can be compact. With a field list that names them, the Receiver attaches the
fields its detections read, and a detection that reads only attached fields can run as typed. The
`/tenx-alert` endpoint compiles one search for compact events, and, once scheduled, the **Compile Scheduled Searches** saved search compiles every
scheduled search, in the app each lives in (see
[Compiling every scheduled search](https://github.com/log-10x/splunk-app/blob/main/SAVE_TIME_ALERTS.md#compiling-every-scheduled-search)).

Measured on a Splunk Cloud Platform 10.8.0.2 trial, one node with 4 vCPU, with app 1.3.9, the Windows
add-on 12.0.0 and CIM 8.9.0. The detections are 87 Windows Security detections of Splunk's
security_content repository (Apache License 2.0): 72 searches over the `wineventlog_security` macro
and 15 `tstats` searches on the Authentication, Change and Endpoint.Processes data models, chosen among
the detections whose tests name a Windows Security XML sample of Splunk's attack_data. The events are
the 382 Windows Security XML events of those samples, indexed raw in one index and compact, under
`XmlWinEventLog`, in another. Each detection's source macro was set to the index of its side. Each
detection first ran as typed on the compact index; a detection whose rows differed from the raw
index's was then sent as written to `/tenx-alert` in the `search` app, and its compiled search was run.
Rows were compared with the raw index's rows field
by field over all time, after removing fields that differ by construction, such as `index`, `punct`
and `linecount`. `tests/support/escu_windows_security_87.json` names the security_content commit and
gives each detection's file, search and result with each field list.

| Field list on the Receiver | How the events reached the Receiver | Equal to raw | Equal, as typed | Equal, compiled | Compiled, different |
|---|---|---:|---:|---:|---:|
| `windows-security-xml` as shipped, 42 entries | A file, through Fluent Bit's `tail` input | 76 of 87 | 24 | 52 | 11 |
| [`profiles/windows-security-xml-wide.yaml`](https://github.com/log-10x/splunk-app/blob/main/profiles/windows-security-xml-wide.yaml) without its 13 network event and 4798 fields and its 4 event 1102 fields, and with `IpAddress` also attached as `src_ip`, 102 entries | One record per event, posted to Fluent Bit's `http` input | 86 of 87 | 85 | 1 | 1 |

With the shipped list, 10 of the 11 differences are carriage returns. Fluent Bit's `tail` input drops
the carriage return before each line feed (see
[What Splunk Indexes for a Compact Event](#what-splunk-indexes-for-a-compact-event)), so a value such
as `TaskContent` reads `\n` on the compact side where raw reads `\r\n`; with carriage returns removed,
their rows equal raw. The other difference, and the one with the wide list, is Windows AD Short Lived
Domain Account ServicePrincipalName, which ends in `transaction` with no `table`: the compiled search
returns the same 3 rows, which carry fields the raw rows do not, and every field both carry is equal
with carriage returns removed. With the wide list, the one detection compiled and equal is ConnectWise
ScreenConnect Path Traversal Windows SACL, whose terms read `file_path` and `file_name`, which the
Windows add-on computes at search time.

Sent with `app=search`, `owner=sc_admin` and `confirm=true`, six of the compiled detections were written as
saved searches in the `search` app for that owner, each with the compiled search and the text sent
stored as `tenx_original_search`.

Sysmon was measured on the same trial with app 1.3.14, the Sysmon add-on 5.0.2, the Windows add-on
12.0.0, CIM 8.9.0 and ES Content Update 6.12.0. The detections are 63 Sysmon detections of the same
security_content commit, each a `tstats` search on the Endpoint.Processes data model, run as typed
with no `tx` over the 86 Sysmon events of their attack_data samples, indexed raw in one index and
compact in another: once with the shipped `sysmon` profile and twice with that profile and `Channel`.
In each of the three runs, 62 of 63 returned the raw index's rows. The other, Windows SCCM Smsexec
Spawned a Suspicious Child Process, returned no row on raw and one row on compact. Its one matching
event is a Sysmon event 1 whose XML writes `<Data Name="...">` with double quotes, as 3 of the 86
sample events do. The `EventData` extractions of the Sysmon add-on (`[sysmon-data]`, read in 5.0.1)
and of the Windows add-on (`[eventdata_xml_data]`) match single-quoted names, and on raw that event
carries no `EventData` field. The Receiver's XML reader reads either quote form, so the compact event
carries `ParentImage` and `Image` with the values in the event text, and the detection returns its
row.

#### Detections Compiled in One Pass

Measured on the same Splunk Cloud Platform 10.8.0.2 trial with app 1.3.10, the Windows add-on 12.0.0
and CIM 8.9.0, on the same events and indexes as the table above for each field list: the 382 Windows
Security XML events, indexed raw in one index and compact, under `XmlWinEventLog`, in another. The 87
detections of `tests/support/escu_windows_security_87.json` were saved as written as scheduled
searches of sc_admin in the `search` app. One run of `| tenxcompile app=search names="m_autopass_*"`,
the command the **Compile Scheduled Searches** saved search runs, limited to those searches, took all
87 with no step for each search. Each search was then run on the compact index as the pass left it,
compiled or as typed, and as typed on the raw index, over all time, and the rows compared as above.
`| tenxcompile restore=all`, limited the same way, then put back every search the pass compiled.

| Field list on the Receiver | Equal to raw | Equal, compiled | Equal, left as typed | Compiled, different | Written as expected | Put back | Pass, 87 searches | Restore |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `windows-security-xml` as shipped, 42 entries | 76 of 87 | 61 | 15 | 11 | 72 of 72 | 72 of 72 | 8.728 s | 5.652 s |
| [`profiles/windows-security-xml-wide.yaml`](https://github.com/log-10x/splunk-app/blob/main/profiles/windows-security-xml-wide.yaml) without its 13 network event and 4798 fields and its 4 event 1102 fields, and with `IpAddress` also attached as `src_ip`, 102 entries | 86 of 87 | 71 | 15 | 1 | 72 of 72 | 72 of 72 | 7.214 s | 5.384 s |

A search written as expected has the compiled search as its search and the text as typed in
`tenx_original_search`; a search put back has the text as typed as its search. With the wide list, the
one difference is Windows AD Short Lived Domain Account ServicePrincipalName, the search ending in
`transaction` above: its compiled search returns the same 3 rows, which carry fields the raw rows do
not, and every field both carry is equal with carriage returns removed. With the shipped list, 10 of
the 11 differences are equal to raw with carriage returns removed, and the other is the same
`transaction` search.

The pass decides from the compile alone, before any search runs (`bin/tenx_compile_pass.py`): it
writes a search whose compile is NATIVE, here the 72 whose leading search reads the
`wineventlog_security` macro, and leaves as written a search the compile passes through, here the 15
that open with `| tstats` on the data models. Of the 72 it compiled, 70 with the wide list and 9 with
the shipped list had returned the raw index's rows as typed in
[Detections on Compact Events](#detections-on-compact-events).

With app 1.3.12 on the same stack and events and the wide list, the 87 detections were saved as
scheduled searches of sc_admin shared with their app, alternately in the `search` app (44) and in
`Splunk_SA_CIM` (43), with their macros shared with every app for the run. The **Compile Scheduled
Searches** saved search as shipped was dispatched once through the REST API, and Splunk ran the job as
`splunk-system-user`. The pass returned 112 rows in 6.087 s: 72 searches compiled, 15 left as typed,
and the 25 scheduled searches of `splunk_instance_monitoring`, `splunk_instrumentation` and
`splunk_rapid_diag`, apps that ship with Splunk, skipped. Of the 87 detections, 86 returned the raw
index's rows, 71 compiled and 15 as typed, and the other is the same `transaction` search, whose rows
differ as above. The pass wrote each of the 72 compiled searches to the shared saved search itself,
with the text as typed in `tenx_original_search` and no other copy of its name, 72 of 72, and each
compiled search equals the one sc_admin gets for the same detection from `/tenx-alert` in the `search`
app, 72 of 72. `| tenxcompile restore=all` returned 72 rows in 4.393 s and put back 72 of 72. The pass
compiled none of the 274 saved searches sc_admin read on the stack before the run, and after the restore
none of them differed from that read in its search or its `tenx_` keys.

With app 1.3.14 on the same stack and ES Content Update 6.12.0, which ships its 2,281 detections
scheduled and switched off, the detection ESCU - Windows Firewall Rule Added - Rule was switched on
and the pass was run limited to it. The pass compiled it, wrote the compiled search to that app's
saved search, shared globally, and recorded in `tenx_shipped_search` the digest of the text the app
ships, equal to the digest of the search read before the run. Recompile Compiled Alerts compares that
digest with the text the app ships and compiles the new text when a content update ships one
(`bin/tenx_compile_pass.py`).
`| tenxcompile restore="ESCU - Windows Firewall Rule Added - Rule" app=DA-ESS-ContentUpdate` put back
the search as shipped, and it was switched off again.

#### Attached Fields Through the HTTP Event Collector

On the route of [Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver), give the Receiver the
source's profile and leave the three `compactFields` options of step 2 unset. Each compact record then
comes back with its fields as one JSON object under `fields`.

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
    Copy              fields.Computer host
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
    Allowlist_key     host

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

`Copy fields.Computer host` gives each Windows Security event the host of the computer that wrote it,
from the `Computer` field the Windows profiles attach. For another source, set `host` to the host its
raw events carry, with `Add host <host>` in place of that line. The record carries no `time`: the
app's `tenx-event-time` transform sets `_time` from the time the Receiver wrote in the event (see
[Event Time by Source](#event-time-by-source)).

The attached fields are indexed fields, and Splunk counts the event text against the licence: on
Splunk Cloud Platform 10.8.0.2, `license_usage.log` counted 112,621,574 bytes for 559,673 compact
classic Windows Security events with 40 attached fields, and 260,454,097 bytes for 1,120,630 FortiGate
events with 51, each the byte count of the event text sent.

The last filter drops every other key of the record. The HEC refuses a request whose record holds a key
it does not read, such as those a `kubernetes` filter adds. Fluent Bit does not send that request again.

Some add-ons set the sourcetype from the event text, as the FortiGate add-on does from `type`. For such
a source, put two `modify` filters per value in place of the first one. The first reads the attached
field. The second serves an event sent as text, which carries no attached fields (see
[Events Sent as Text](#events-sent-as-text)): it reads the first `type=` in the line that names one of
the four types, as the add-on's `force_sourcetype_fortigate` does. For `traffic`:

```
[FILTER]
    Name              modify
    Match             tenx.src.app
    Condition         Key_value_equals $fields['type'] traffic
    Add               tenx_sourcetype fortigate_traffic

[FILTER]
    Name              modify
    Match             tenx.src.app
    Condition         Key_does_not_exist fields
    Condition         Key_value_matches log ^(?:(?!\btype="?(?:traffic|utm|event|anomaly)\b).)*\btype="?traffic\b
    Add               tenx_sourcetype fortigate_traffic
```

Repeat the pair for `utm`, `event` and `anomaly`.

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

The Receiver sends an event as its own text, without a template or attached fields, in the same
stream as the compact events, when the event is 65,535 characters or more. With a field profile it
also does so, as the field options in its `pipelines/run/transform/fields/config.yaml` (release
1.1.183) state, when:

- the field readers cannot be sure of the event's fields;
- a value is longer than `compactFieldsMaxValue`, 1,000 UTF-8 bytes by default;
- a value holds a character that `compactFieldsUnsafeChars` matches, by default any control character;
- the record already has the key the fields are written under (`compactFieldsKey`).

Of the 4,497 FortiGate IPS and antivirus events measured in
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype), the
Receiver sent 9 as text.

Such an event carries the `tenx_sourcetype` its route gives it: the filters of
[Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver) add it to every record, and for
FortiGate read it from the line's `type=`. Where the props line of
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype) is set,
the event is then indexed under its original sourcetype with its whole text; elsewhere it is indexed
as `tenx_encoded`. A compact event starts with `~`; an event sent as text never does, so the app
tells the two apart by that first character.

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
the original text. The measurements below come in three groups, in this order:

1. [Sources with a field profile](#sources-with-a-field-profile-searched-as-typed): detections, data
   models, field searches and `stats` written as on the raw events, without `tx`.
2. [Free-text search through `tx`](#free-text-search-through-tx-on-any-source), on any source: a
   keyword, a phrase, or a search that reads the event text.
3. [Field and tag searches through `tx` on a source without a field profile](#field-and-tag-searches-through-tx-on-a-source-without-a-field-profile),
   which expand every compact event in range.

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
- Windows Security as classic text: 559,673 events of Boss of the SOC v1, measured in
  [Measured at 559,673 Events](#measured-at-559673-events-on-splunk-cloud-platform).
- FortiGate traffic: 1,120,630 events of Boss of the SOC v1, measured in
  [Measured at 1,120,630 FortiGate Events](#measured-at-1120630-fortigate-events-on-splunk-cloud-platform).

The classic Windows and FortiGate traffic sets replayed 24 times, 40,327,272 events a side, were
measured on Splunk Enterprise in
[Measured at 40,327,272 Events per Side](#measured-at-40327272-events-per-side-on-splunk-enterprise).

Processor time is measured for a mix of searches run back to back, raw and compact, on the same
stack. Each mix ran its searches in passes for at least 100 seconds an arm, in the order raw, compact,
raw, compact, with 20 seconds between arms and 60 seconds idle before and after. CPU is read from
`_introspection` (the splunkd processes and the host, sampled every 10 seconds), net of the idle
arms' mean; a pass is one run of every search in the mix, and a figure per search is the figure per
pass divided by the searches in the mix. Two runs were made: in the first, all 915 jobs returned the
same numbers of events and results as the raw side, and each event search returned the same event
times; in the second, all 576 jobs returned the same numbers of events and results as the raw side.
Two limits apply to every processor table. Hostwide reports 2 cores on this stack where
`server/info` reports 4, so the host and splunkd columns are not on one scale. The splunkd figures
come from samples every 10 seconds, which miss a search process that ends between two samples, as
most raw searches here do (0.2 to 1.2 s each).

#### Sources with a Field Profile, Searched as Typed

These searches run without `tx` and expand nothing:

- On a source whose Receiver attaches its add-on's fields (the source's field profile) and whose
  compact events are indexed under their original sourcetype (see
  [Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)), a
  search written as on the raw events, without `tx`, that reads only attached fields: tags, event
  types, field comparisons, `stats`, and the CIM data models and their accelerations, through `tstats`
  or a `datamodel` search. The tables below measure this on Windows Security XML events and on
  application logs; the data models were also checked, for equal results, on Windows Security as
  classic text and on FortiGate (see [Sources and Routes](#sources-and-routes)).
- On any compact event, with a profile or without one, `tstats` and counts by index, host, source or
  `tenx_sourcetype`, such as `| tstats count where index=<index> by host`. On the heavy-forwarder and
  Universal Forwarder file routes, a count per pattern, `| tstats count where index=<index> by tenx_pattern`
  (see [Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder)).

Windows Security XML, 199,464 events, with the Receiver's profile `@run/fields/windows-security-xml.yaml`
(42 field names over the set, 15.9 attached to an event on average) and the compact events indexed as
`XmlWinEventLog`, searched as typed, without `tx`:

| Search | Raw s | Compact s | Compact / raw | Events, raw and compact | Results, raw and compact |
|---|---|---|---|---|---|
| `tag=authentication action=failure` | 0.544 | 0.385 | 0.71 | 2,400 and 2,400 | 2,400 and 2,400 |
| `\| tstats summariesonly=false count from datamodel=Authentication where index=<index> by Authentication.action` | 0.840 | 0.738 | 0.88 | 3,696 and 3,696 | 2 and 2 rows |
| `EventCode=4625 \| stats count by user` | 0.235 | 0.211 | 0.90 | 1,200 and 1,200 | 50 and 50 rows |
| `\| tstats summariesonly=false count from datamodel=Change where index=<index> by All_Changes.object_category All_Changes.action` | 8.942 | 3.328 | 0.37 | 8,448 and 8,448 | 5 and 5 rows |

A source with the profile takes these searches as typed. Written through `tx` instead, the tag search
read all 199,464 compact events where the raw search read 4,272, and took 135.440 s against 0.528 s
raw (256 times), with 2,400 and 2,400 events and results.

Application logs, 197,430 lines, with the Receiver's profile `@run/fields/kubernetes-json.yaml` (six
field names, `stream` and five `kubernetes.*` fields) and the compact events indexed as
`otel_k8s_json`, searched as typed, without `tx`. The field search read 39,292 compact events where
the raw search read 39,914:

| Search | Raw s | Compact s | Compact / raw | Events, raw and compact | Results, raw and compact |
|---|---|---|---|---|---|
| `kubernetes.container_name=cart` | 0.574 | 0.501 | 0.87 | 39,292 and 39,292 | 39,292 and 39,292 |
| `\| stats count by kubernetes.container_name` | 1.174 | 0.499 | 0.43 | 197,430 and 197,430 | 36 and 36 rows |

`tstats` by host and source, on the sets indexed as `tenx_encoded`, without `tx` (by `tenx_sourcetype`
on the compact side where the raw search reads `sourcetype`):

| Set | Search | Raw s | Compact s | Compact / raw | Events read, raw and compact |
|---|---|---|---|---|---|
| Application, 197,430 | `\| tstats count by host source` | 0.139 | 0.143 | 1.03 | 197,430 and 197,430 |
| Windows, 199,464 | `\| tstats count by host source` | 0.136 | 0.142 | 1.05 | 199,464 and 199,464 |
| Windows, 199,464 | `\| tstats count by sourcetype` (raw), `by tenx_sourcetype` (compact) | 0.129 | 0.141 | 1.10 | 199,464 and 199,464 |

Processor time for the profiled sets. The Windows mix is the detection and data model searches,
typed; the application mix is a hunting mix of one keyword through `tx` and two searches typed:

| Mix | Passes, raw and compact | splunkd CPU-s per pass, raw and compact | Host CPU-s per pass, raw and compact | splunkd CPU-s per search, raw and compact | Host CPU-s per search, raw and compact |
|---|---|---|---|---|---|
| Windows 199,464 with the profile, typed: the four searches of the Windows table above and `\| datamodel Authentication Authentication search \| search index=<index> \| stats count by Authentication.action` (first run) | 18 and 30 | 1.062 and 0.339 | 4.765 and 2.842 | 0.212 and 0.068 | 0.953 and 0.568 |
| Application with the profile: `` `tx` action ``, and `kubernetes.container_name=cart` and `\| stats count by kubernetes.container_name` typed (second run) | 65 and 47 | 0.098 and 0.445 | 1.722 and 2.035 | 0.033 and 0.148 | 0.574 and 0.678 |

The Windows Security XML profile's attached fields added index size in hot buckets: with the shipped
profile, the 8,311 Windows events took 3.863 MB of hot buckets against 2.684 MB raw in the first run of
[Indexing CPU and Index Size](#indexing-cpu-and-index-size), and 3.762 MB against 2.508 MB in the second.

#### Measured at 559,673 Events on Splunk Cloud Platform

The newest 559,673 events of the Boss of the SOC v1 `WinEventLog:Security`
export, 26.5 hours from 1,757 hosts (599,999,157 bytes raw), on the same Splunk Cloud Platform
10.8.0.2 node. Receiver 1.1.183 made the events compact with the Windows Security classic field profile
(40 attached fields), and they were indexed under `WinEventLog` with the props line of
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype); the
same events were indexed raw in a second index. Splunk's `license_usage.log` counted 599,999,157
bytes raw, 112,621,574 bytes of compact events and 1,383,969 bytes of 1,096 template records sent
once, 19.00% of the raw bytes, a reduction of 81.00%; each figure equals the byte count of the event
text sent, and Splunk counted no bytes for the 40 attached fields (the classic Windows row of
[Measured Licence Reduction by Source](#measured-licence-reduction-by-source)).

Every search below returned the same result on the compact index as on the raw index, compared row
by row, among them `Keywords="Audit Failure"`, whose value exists only in the template text: typed
without `tx`, it returned the same 826 events, from the indexed field the profile attaches. Median
seconds on this node, 5 runs after a warm-up for the 559,673-event set and 4 for the others; "s / 100k"
is seconds per 100,000 events in the set. The 8,311-event set is real Windows Security XML, the
199,464-event set is those events copied 24 times with shifted times and record ids, and the
197,430-event set is the application logs with their profile.

Typed searches and `tstats`, without `tx`:

| Search | Set | Events | Raw s | Compact s | Raw s / 100k | Compact s / 100k |
|---|---|---:|---:|---:|---:|---:|
| `\| stats count by kubernetes.container_name`, typed | Application logs with the profile | 197,430 | 1.174 | 0.499 | 0.595 | 0.253 |
| `\| stats count by EventCode`, typed | Windows classic with the profile | 559,673 | 11.471 | 2.247 | 2.050 | 0.401 |
| `EventCode=4625 \| stats count by user`, typed | Windows XML copied, with the profile | 199,464 | 0.235 | 0.211 | 0.118 | 0.106 |
| `EventCode=4670`, typed (2,673 events) | Windows classic with the profile | 559,673 | 0.601 | 0.476 | 0.107 | 0.085 |
| `\| tstats count by host source` | Windows XML, `tenx_encoded` | 8,311 | 0.124 | 0.124 | 1.492 | 1.492 |
| `\| tstats count by host source` | Windows XML copied, `tenx_encoded` | 199,464 | 0.136 | 0.142 | 0.068 | 0.071 |
| `\| tstats count by sourcetype host` | Windows classic with the profile | 559,673 | 0.204 | 0.208 | 0.036 | 0.037 |

The same scale runs measured a rare word through `tx`, in
[Free-Text Search Through `tx`](#free-text-search-through-tx-on-any-source), and a `tx` search with no
narrowing word, in
[Field and Tag Searches Through `tx` on a Source Without a Field Profile](#field-and-tag-searches-through-tx-on-a-source-without-a-field-profile).

- A `tstats` search, a selective typed field search and a `tx` search with a rare word took about
  the same time on each set size, so their time per event fell as the set grew.
- A `tx` search with no narrowing word expands every event in range. Its time grew with the set, at
  0.25 to 0.41 milliseconds per event on this node.
- These are figures for one node and the sets of these tables, up to 559,673 events (600 MB of raw
  text). The same sets replayed to 40,327,272 events a side (28.8 GB of raw text) were measured on one
  Splunk Enterprise node in
  [Measured at 40,327,272 Events per Side](#measured-at-40327272-events-per-side-on-splunk-enterprise).
  Neither measures an indexer cluster, and each ran one search at a time; the fifteen-search mix with
  4 and 8 searches in flight on one node is in
  [Measured With Searches in Parallel](#measured-with-searches-in-parallel-on-splunk-enterprise).

#### Measured at 1,120,630 FortiGate Events on Splunk Cloud Platform

The newest 1,120,630 events of the Boss of the SOC v1 `fgt_traffic` export are 53.8 hours from one
firewall (599,999,785 bytes raw). They were measured on the same Splunk Cloud Platform 10.8.0.2 node.
Receiver 1.1.183 made the events compact with the `fortigate` field profile, which attaches 51 fields.
They were indexed under `fortigate_traffic` with the props line of
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype), and
the same events were indexed raw in a second index.

The lines start with a syslog header, which carries no year, so the compact events were sent with
`tenx_time=sender`. Each then kept the time it was sent with, the raw event's time (see
[Event Time by Source](#event-time-by-source)).

The FortiGate add-on was not installed on this node. The raw events' fields are therefore those
Splunk extracts from the key=value pairs, and the compact events' fields are those the profile attaches.

Splunk's `license_usage.log` counted:
- 599,999,785 bytes raw;
- 260,454,097 bytes of compact events;
- 183,743 bytes of 389 template records, sent once.

The compact events and templates came to 43.44% of the raw bytes, a reduction of 56.56%. Each
figure equals the byte count of the event text sent. Splunk counted no bytes for the 51 attached
fields or for `tenx_time`. The FortiGate traffic row of
[Measured Licence Reduction by Source](#measured-licence-reduction-by-source) gives the same bytes.

Every search below returned the same result on the compact index as on the raw index, compared row
by row. One of them is `action=close`, whose value exists only in the template text. Typed without
`tx`, it returned the same 17,221 events, from the indexed field the profile attaches. Times are
median seconds on this node over 5 runs after a warm-up. "s / 100k" is seconds per 100,000 events
in the set.

| Search | How the compact events were searched | Raw s | Compact s | Raw s / 100k | Compact s / 100k |
|---|---|---:|---:|---:|---:|
| `\| stats count by action` | Typed | 5.424 | 3.872 | 0.484 | 0.346 |
| `dstport=123` (11,707 events) | Typed | 0.674 | 0.619 | 0.060 | 0.055 |
| `action=close` (17,221 events) | Typed | 0.664 | 0.601 | 0.059 | 0.054 |
| `\| tstats count by sourcetype host` | As typed | 0.202 | 0.191 | 0.018 | 0.017 |
| `bahamas` (21 events) | `` `tx` bahamas `` | 0.169 | 2.286 | 0.015 | 0.204 |
| `\| stats count` over every event | `` `tx` \| stats count `` | 1.494 | 291.915 | 0.133 | 26.049 |

The three typed searches took the same time as raw or less on the compact index, and `tstats` took
the same time. Through `tx` the compact index took longer than raw in both modes:
- A rare word took 2.286 s against 0.169 s.
- A search with no narrowing word expanded all 1,120,630 events in 291.915 s against 1.494 s raw,
  0.26 milliseconds per event.

Across the four set sizes, 8,311 to 1,120,630 events:
- `tstats` took 0.124 to 0.208 s.
- A rare word through `tx` took 2.286 to 3.638 s.
- Full expansion through `tx` took 0.25 to 0.41 milliseconds per event.

These are figures for one node. The same set replayed 24 times, 26,895,120 events, is in
[Measured at 40,327,272 Events per Side](#measured-at-40327272-events-per-side-on-splunk-enterprise),
also on one node. Neither measures an indexer cluster, and each ran one search at a time; the
fifteen-search mix with 4 and 8 searches in flight on one node is in
[Measured With Searches in Parallel](#measured-with-searches-in-parallel-on-splunk-enterprise).

#### Measured Over Eight Hours on Splunk Cloud Platform

One fixed mix of 22 searches ran for eight hours on the same Splunk Cloud Platform 10.8.0.2 node.
Each search ran on the raw index and on the compact index of its set, with the
compact events indexed under their original sourcetype with the set's field profile, as in the
sections above. The mix, in each pass:

- Windows Security XML copied, 199,464 events: the five detection and data model searches of
  [Sources with a Field Profile](#sources-with-a-field-profile-searched-as-typed), typed.
- Application logs, 197,430 lines: `` `tx` action ``, and `kubernetes.container_name=cart` and
  `| stats count by kubernetes.container_name` typed.
- Windows Security as classic text, 559,673 events: `tag=authentication action=failure`,
  `EventCode=4625 | stats count by user` and the Authentication and Change `tstats` searches, typed;
  `EventCode=4670`, `Keywords="Audit Failure"`, `| stats count by EventCode` and
  `| tstats count by sourcetype host`, typed; and `` `tx` barney ``. The first four returned no events
  on either index, as the set contains no event 4625 and the stack's CIM index macros named the Windows
  XML indexes only.
- FortiGate traffic, 1,120,630 events: `dstport=123`, `action=close`, `| stats count by action` and
  `| tstats count by sourcetype host`, typed, and `` `tx` bahamas ``.

The run had eight arms of 54 minutes in the order raw, compact, raw, compact, raw, compact, raw,
compact, with 60 seconds between arms and 10 minutes idle before and after. Each arm started a pass
every 180 seconds, 18 passes and 396 searches an arm, and every pass finished within its 180 seconds.
Host CPU is Hostwide `_introspection`, sampled every 10 seconds, net of the idle arms' mean. All 3,168
jobs returned the same numbers of events and results as the same search on the raw index.

| Side | Arms | Passes | Searches | Host CPU-s | Host CPU-s per pass | Job run time, s |
|---|---:|---:|---:|---:|---:|---:|
| Raw | 4 | 72 | 1,584 | 1,322.2 | 18.36 | 2,747 |
| Compact | 4 | 72 | 1,584 | 1,064.5 | 14.79 | 1,871 |

| Arm | Side | Host CPU-s per pass |
|---|---|---:|
| 1 | Raw | 20.49 |
| 2 | Compact | 15.17 |
| 3 | Raw | 18.59 |
| 4 | Compact | 14.78 |
| 5 | Raw | 18.44 |
| 6 | Compact | 15.03 |
| 7 | Raw | 15.92 |
| 8 | Compact | 14.16 |

The host figure fell across the night on both sides, and raw ran first in every pair of arms. A
least-squares fit over the eight arms, with a linear trend and a term for the side, gives 3.2 host
CPU-s per pass less on compact for this mix (17% of raw), with a 95% interval of 1.5 to 4.9. The seven
pairs of neighbouring arms differ by 0.9 to 5.3 host CPU-s per pass.

The longest searches by median were the Change data model `tstats` on Windows Security XML, 8.874 s
raw and 3.416 s compact, and `| stats count by EventCode` on the classic Windows set, 11.582 s and
2.338 s. Each word through `tx` took 2.0 to 2.4 s on the compact index against about 0.17 s raw.

These figures are for this mix at one pass every 180 seconds, on one node with 4 vCPU by `server/info`,
with these four sets, over one night. Four of the 22 searches returned no events on either index.
Hostwide reports 2 cores on this stack where `server/info` reports 4, and the app's scheduled searches
ran in every arm.

#### Measured at 40,327,272 Events per Side on Splunk Enterprise

Splunk Enterprise 10.6.2.5 on one machine with 16 vCPU and 64 GB of memory (AWS m7i.4xlarge), with
the Windows add-on 12.0.0. The classic Windows set of 559,673 events and the FortiGate traffic set of
1,120,630 events were each replayed 24 times, each replay moved by whole days and given host names of
its own, and made compact by Receiver 1.1.183 with their profiles: 13,432,152 classic Windows events
from 42,168 hosts (14,399,979,768 bytes raw) and 26,895,120 FortiGate traffic events
(14,399,994,840 bytes raw), 40,327,272 events and 28,799,974,608 bytes of raw text on each side. Raw
and compact events went through the HTTP Event Collector into indexes of their own, under `WinEventLog`
and `fortigate_traffic`, and the CIM index macros named the two Windows indexes. `license_usage.log`
counted 81.25% less for the classic Windows set and 56.59% less for FortiGate traffic, template
records included (the last two rows of
[Measured Licence Reduction by Source](#measured-licence-reduction-by-source)); index size is in
[Indexing CPU and Index Size](#indexing-cpu-and-index-size).

A rare word through `tx` over each whole set, median of 5 runs after a warm-up, each side's events
equal by time and text, with splunkd CPU around each search:

| Set | Search | Events, raw and `tx` | Raw s | `tx` s | splunkd CPU-s, raw and `tx` |
|---|---|---:|---:|---:|---:|
| Windows classic, 13,432,152 | `barney` | 480 and 480 | 0.190 | 2.219 | 0.25 and 2.86 |
| FortiGate traffic, 26,895,120 | `bahamas` | 504 and 504 | 0.148 | 1.964 | 0.22 and 2.72 |

A `tx` search with no narrowing word, `` `tx` | stats count ``, over a bounded slice of each set, the
time range of the original set within it, one run each; every event in the slice expanded:

| Set | Events in the slice | Raw `stats count` s | `tx` s | ms per event | splunkd CPU-s |
|---|---:|---:|---:|---:|---:|
| Windows classic | 559,673 | 1.309 | 146.696 | 0.262 | 165.69 |
| FortiGate traffic | 1,120,630 | 0.959 | 164.206 | 0.147 | 190.25 |

The same slices took 227.116 s and 291.915 s on the 4-vCPU Splunk Cloud Platform node of the sections
above.

**Search mix.** Fifteen searches, each over its set's whole range, ran one after another in each pass:

| Set | Search | Compact side reads | Events, results | Raw s | Compact s |
|---|---|---|---|---:|---:|
| Windows classic | `tag=authentication action=success` | Attached fields, through the add-on's event types and tags | 514,363 events | 29.61 | 15.27 |
| Windows classic | `\| tstats summariesonly=false count from datamodel=Authentication where index=<index> by Authentication.action` | Attached fields, through the data model | 5,664 events, 2 rows | 54.10 | 43.77 |
| Windows classic | `\| datamodel Authentication Authentication search \| search index=<index> \| stats count by action` | Attached fields, through the data model | 5,664 events, 2 rows | 52.61 | 41.01 |
| Windows classic | `EventCode=4624 \| stats count by user` | Attached fields | 546,168 events, 42,260 rows | 29.73 | 19.84 |
| Windows classic | `\| tstats summariesonly=false count from datamodel=Change where index=<index> by All_Changes.object_category All_Changes.action` | Attached fields, through the data model | 4,616,040 events, 5 rows | 393.84 | 248.34 |
| Windows classic | `EventCode=4670` | Attached field | 64,152 events | 5.54 | 4.56 |
| Windows classic | `Keywords="Audit Failure"` | Attached field | 19,824 events | 3.07 | 3.03 |
| Windows classic | `\| stats count by EventCode` | Attached field | 13,432,152 events, 18 rows | 179.94 | 36.97 |
| Windows classic | `\| tstats count where index=<index> by sourcetype host` | Index metadata, as raw | 42,168 rows | 1.55 | 1.59 |
| Windows classic | `barney` | `` `tx` barney `` | 480 events | 0.19 | 2.02 |
| FortiGate traffic | `dstport=123` | Attached field | 280,968 events | 7.42 | 7.01 |
| FortiGate traffic | `action=close` | Attached field | 413,304 events | 6.71 | 6.36 |
| FortiGate traffic | `\| stats count by action` | Attached field | 26,895,120 events, 5 rows | 74.89 | 48.34 |
| FortiGate traffic | `\| tstats count where index=<index> by sourcetype host` | Index metadata, as raw | 24 rows | 1.09 | 1.05 |
| FortiGate traffic | `bahamas` | `` `tx` bahamas `` | 504 events | 0.15 | 1.66 |

Times are the mean job run time (`runDuration`) over the 12 raw and 16 compact runs of each search. On
the compact side the field searches, `stats` and data model searches read the fields the profiles
attach as indexed fields, directly or through the add-on's event types, tags and data models; on the
raw side Splunk extracts the same fields from the event text at search time. No arm indexed those
fields on raw events. Two searches of the mix of
[Measured Over Eight Hours](#measured-over-eight-hours-on-splunk-cloud-platform) returned nothing on
either side in a check pass and were replaced by the same shape on values the set contains:
`action=failure` by `action=success`, and `EventCode=4625` by `EventCode=4624`.

The run had eight arms in the order raw, compact, compact, raw, raw, compact, compact, raw, with 60
seconds between arms and 15 minutes idle before and after. Each arm started passes until 1,860 seconds
had passed and finished the pass under way. Box CPU is the whole machine's CPU time from `/proc` at the
start and end of each arm, net of the mean rate of the two idle periods, 0.602 and 0.159 cores. All 420
jobs finished, and each returned the same numbers of events and results as the same search on raw in
the check pass.

| Arm | Side | Passes | Box CPU-s per pass, net of idle |
|---|---|---:|---:|
| 1 | Raw | 3 | 936.13 |
| 2 | Compact | 4 | 752.65 |
| 3 | Compact | 4 | 454.75 |
| 4 | Raw | 3 | 1,043.03 |
| 5 | Raw | 3 | 1,036.27 |
| 6 | Compact | 4 | 448.49 |
| 7 | Compact | 4 | 700.74 |
| 8 | Raw | 3 | 986.11 |

| Side | Passes | Searches | Box CPU-s, net of idle | Per pass | splunkd child process CPU-s, net of idle | Per pass | Job run time, s |
|---|---:|---:|---:|---:|---:|---:|---:|
| Raw | 12 | 180 | 12,004.6 | 1,000.38 | 11,877.1 | 989.76 | 10,085 |
| Compact | 16 | 240 | 9,426.5 | 589.16 | 9,382.5 | 586.41 | 7,693 |

The splunkd child processes are its search processes and the app's Python commands. Net of the first
idle period alone, box CPU per pass is 813.0 raw and 480.9 compact; net of the second alone, 1,187.8
and 697.4.

These figures are for one node with 16 vCPU, searches run one at a time, and these two sets of 28.8
GB of raw text a side.

#### Measured Against Raw With the Same Fields Indexed, on Splunk Enterprise

The same machine, Splunk Enterprise 10.6.2.5 with the Windows add-on 12.0.0 and app 1.3.14, the same
two sets replayed 8 times: 4,477,384 classic Windows events from 14,056 hosts and 8,965,040 FortiGate
traffic events, 13,442,424 events and 9,599,991,536 bytes of raw text on each side. Three sides went
through the HTTP Event Collector into indexes of their own: raw, compact, and raw with the same fields
indexed, which is the raw text sent with the fields the Receiver attached to its compact event as
indexed fields, with those names, all but `action`, declared `INDEXED = true` in fields.conf during
that side's arms and check runs.

The mix is the fifteen searches of the section above, with `action=close` replaced by
`vendor_action=close`, which returned nothing on every side in a check pass. Times are the mean job
run time over the 6 raw, 10 compact and 8 runs of raw with fields indexed in the six arms counted
below:

| Set | Search | Events, results on raw | Raw s | Compact s | Raw with fields indexed s |
|---|---|---|---:|---:|---:|
| Windows classic | `tag=authentication action=success` | 351,864 events | 18.29 | 9.33 | 19.12 |
| Windows classic | `\| tstats summariesonly=false count from datamodel=Authentication where index=<index> by Authentication.action` | 1,888 events, 2 rows | 14.23 | 10.95 | 17.02 |
| Windows classic | `\| datamodel Authentication Authentication search \| search index=<index> \| stats count by action` | 1,888 events, 2 rows | 13.44 | 9.67 | 16.46 |
| Windows classic | `EventCode=4624 \| stats count by user` | 182,056 events, 14,148 rows | 8.13 | 4.96 | 9.38 |
| Windows classic | `\| tstats summariesonly=false count from datamodel=Change where index=<index> by All_Changes.object_category All_Changes.action` | 1,538,680 events, 5 rows | 105.36 | 63.44 | 114.85 |
| Windows classic | `EventCode=4670` | 21,384 events | 1.57 | 1.38 | 1.32 |
| Windows classic | `Keywords="Audit Failure"` | 6,608 events | 0.96 | 0.98 | 0.91 |
| Windows classic | `\| stats count by EventCode` | 4,477,384 events, 18 rows | 49.26 | 9.10 | 10.30 |
| Windows classic | `\| tstats count where index=<index> by sourcetype host` | 14,056 rows | 0.48 | 0.46 | 0.45 |
| Windows classic | `barney`, through `tx` on compact | 160 events | 0.14 | 1.41 | 0.14 |
| FortiGate traffic | `dstport=123` | 93,656 events | 3.51 | 2.79 | 1.41 |
| FortiGate traffic | `vendor_action=close` | 137,768 events | 2.80 | 2.37 | 3.08 |
| FortiGate traffic | `\| stats count by action` | 8,965,040 events, 3 rows | 60.28 | 40.59 | 61.61 |
| FortiGate traffic | `\| tstats count where index=<index> by sourcetype host` | 8 rows | 0.37 | 0.37 | 0.36 |
| FortiGate traffic | `bahamas`, through `tx` on compact | 168 events | 0.12 | 1.26 | 0.12 |

On compact, every search returned the raw index's rows in the check pass, and every job of the six
arms returned the raw index's numbers of events and results. On raw with fields indexed, four searches
differ from raw: `tag=authentication action=success` returned 351,736 events, the Change data model
search 4 rows, and the two Authentication data model searches the same numbers of events and rows
with other row values; the other eleven returned the raw index's rows.

The arms ran in the order raw, compact, raw with fields indexed, compact, raw with fields indexed,
raw, raw with fields indexed, with 60 to 79 seconds between arms and 15 minutes idle before the
first. Each arm started passes until 800 seconds had passed and finished the pass under way. The
hourly Rebuild Field Replay saved search ran for 130 s inside the second compact arm. The seventh arm
is not counted: the next hourly run fell inside it and rewrote the field replay macros. Box CPU is
the whole machine's CPU time from `/proc` at the start and end of each arm; net of idle subtracts the
idle period's mean rate, 0.244 cores, over the arm's length.

| Arm | Side | Passes | Box CPU-s | Box CPU-s per pass | Per pass, net of idle |
|---|---|---:|---:|---:|---:|
| 1 | Raw | 3 | 1,012.39 | 337.46 | 267.82 |
| 2 | Compact | 5 | 1,040.10 | 208.02 | 167.92 |
| 3 | Raw with fields indexed | 4 | 1,286.85 | 321.71 | 257.88 |
| 4 | Compact | 5 | 1,184.67 | 236.93 | 196.84 |
| 5 | Raw with fields indexed | 4 | 1,297.79 | 324.45 | 260.39 |
| 6 | Raw | 3 | 1,009.89 | 336.63 | 267.59 |

| Side | Passes | Searches | Box CPU-s | Per pass | Box CPU-s, net of idle | Per pass | splunkd child process CPU-s, net of idle | Per pass | Job run time, s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Raw | 6 | 90 | 2,022.28 | 337.05 | 1,606.2 | 267.70 | 1,606.1 | 267.68 | 1,674 |
| Compact | 10 | 150 | 2,224.77 | 222.48 | 1,823.8 | 182.38 | 1,820.5 | 182.05 | 1,590 |
| Raw with fields indexed | 8 | 120 | 2,584.64 | 323.08 | 2,073.1 | 259.14 | 2,074.1 | 259.26 | 2,052 |

These figures are for one node with 16 vCPU, searches run one at a time, and these two sets of 9.6
GB of raw text a side.

#### Measured With Searches in Parallel, on Splunk Enterprise

The same machine, 16 vCPU on 8 cores, with Splunk Enterprise 10.6.2.5, app 1.3.15 and the raw and
compact indexes of the section above, 13,442,424 events a side (4,477,384 classic Windows events and
8,965,040 FortiGate traffic events), ran the same fifteen searches with K searches in flight, for K
of 1, 4 and 8. A pass is the fifteen searches in one queue taken by K workers, each of which runs a
search to its end and then takes the next. Each side ran 3 passes at each K, the sides alternating.
All 270 jobs finished, none errored, refused or queued, and at every K each search returned the same
events and results on both sides. No K reached a search limit of the machine: its historical search
limit is 14 counted on 8 cores and 22 on 16 virtual cores, and the admin role's `srchJobsQuota` is
50. The app's scheduled searches that fell inside a pass ran for 1 s or less. Box CPU is the whole
machine's busy CPU time from `/proc` over the pass, and splunkd CPU that of the splunkd main process
and its child processes. Medians of the 3 passes:

| K | Side | Wall s | Box CPU-s | splunkd CPU-s | Compact to raw: wall, box CPU, splunkd CPU |
|---:|---|---:|---:|---:|---|
| 1 | Raw | 283.3 | 336.4 | 337.6 | |
| 1 | Compact | 162.0 | 207.4 | 208.2 | 0.572, 0.617, 0.617 |
| 4 | Raw | 115.3 | 327.9 | 328.1 | |
| 4 | Compact | 70.1 | 205.4 | 206.1 | 0.608, 0.627, 0.628 |
| 8 | Raw | 109.5 | 343.5 | 343.4 | |
| 8 | Compact | 66.2 | 222.9 | 223.8 | 0.605, 0.649, 0.652 |

By search, the median job run time of `| stats count by EventCode` was 9.02 s compact against 49.18
s raw at K of 1 and 11.46 s against 50.98 s at K of 8, and that of the Change data model search 61.59
s against 104.25 s and 65.71 s against 108.55 s. The two rare words through `tx` took longer on
compact at every K: `barney` 1.60, 1.46 and 1.97 s against 0.13, 0.13 and 0.14 s raw at K of 1, 4
and 8, and `bahamas` 1.44, 1.33 and 1.50 s against 0.12 s.

These figures are for one node with 16 vCPU, this fifteen-search mix, and at most 8 searches in
flight.

#### Free-Text Search Through `tx`, on Any Source

A keyword search, a search that reads the event text (such as a notable event's drilldown, a
contributing-events search or a correlation search on words of the raw event), a field the Receiver
does not attach, and any search over a source without a field profile take `tx` in front of their
terms; without it they read the compact text. `tx` expands the compact events its prefilter selects,
and gives the add-on's fields that the Receiver does not attach. Its cost is a part per search plus
a part per selected event (see [Sizing a Search](#sizing-a-search)). A word selects its events and the
events of the templates that carry it.

A keyword search through `tx` costs a fixed part per search and a part per event it reads. On the
application set with the profile, measured stage by stage from each job's run time and its `dispatch`
and `command` timings (Splunk Cloud Platform 10.8.0.2, medians of 5 runs after a warm-up), the fixed part is about 1.6 s and each compact
event read adds 0.22 ms: `` `tx` action `` returned 20 events in 1.65 s against 0.17 s raw, and
`` `tx` error `` returned 2,731 events in 2.26 s against 0.21 s raw, each equal to raw text for text.
On the Windows Security sets, the part per search and per event is larger: a `tx` saved search that
read no event took 2.1 to 2.3 s, and each selected event added 0.25 to 0.55 ms (see
[Sizing a Search](#sizing-a-search)).
The stages of `` `tx` action ``:

| Stage | Seconds | Read from |
|---|---|---|
| Prefilter subsearch | 0.30 | The subsearch job's run time, 0.302 and 0.313 |
| Plan subsearch (`tenxjobfield plan`) | 0.26 to 0.30 | Run time 0.295 and 0.256; `dispatch.evaluate.fillnull` 0.27 |
| Words subsearch (`tenxjobfield words`) | 0.25 to 0.31 | Run time 0.251 and 0.310 |
| Field replay setup (281 `foreach`, a macro of 118,702 characters) | 0.22 | `dispatch.evaluate.foreach` |
| Field replay on 20 events (345 invocations) | 0.21 | `command.foreach` |
| Base search, expansion, lookup, extract, dispatch | about 0.2 | The remainder |

Of the fixed part, about 0.55 s goes to starting Python: Splunk starts the app's Python commands nine
times per `tx` search, three times for each of the three subsearches, as `search.log` records.

Keywords through `tx`, from the measurement tables of this section. On the sets without a profile,
indexed as `tenx_encoded`, every row returned the same number of events and of results on both
sides; on the application set with the profile, `action` returned 20 and 20 events and results:

| Set | Search | Raw s | `tx` s | Events read, raw and `tx` |
|---|---|---|---|---|
| Application, 197,430 | `info` (56,353 events) | 0.990 | 15.197 | 56,353 and 126,041 |
| Application, 197,430 | `action` (20 events) | 0.166 | 2.167 | 20 and 160 |
| Application, 197,430, with the profile | `action` (20 events) | 0.167 | 1.648 | 20 and 181 |
| Application, 197,430 | `kubernetes.container_name=cart cart`, a field comparison with a word of its value | 0.686 | 6.460 | 39,914 and 39,927 |
| Windows, 199,464 | `images` (45,456 events) | 1.109 | 24.680 | 45,456 and 46,921 |
| Windows, 199,464 | `anonymous` (24 events) | 0.228 | 3.638 | 24 and 24 |
| Windows, 199,464 | `EventCode=4663 4663`, a field comparison with a word of its value | 11.637 | 104.162 | 183,576 and 183,576 |


A rare word through `tx` by set size, from the runs of
[Measured at 559,673 Events](#measured-at-559673-events-on-splunk-cloud-platform) and
[Measured at 1,120,630 FortiGate Events](#measured-at-1120630-fortigate-events-on-splunk-cloud-platform):

| Search | Set | Events | Raw s | `tx` s | Raw s / 100k | `tx` s / 100k |
|---|---|---:|---:|---:|---:|---:|
| `` `tx` account `` (20 events) | Windows XML, `tenx_encoded` | 8,311 | 0.167 | 2.516 | 2.009 | 30.273 |
| `` `tx` anonymous `` (24 events) | Windows XML copied, `tenx_encoded` | 199,464 | 0.228 | 3.638 | 0.114 | 1.824 |
| `` `tx` barney `` (20 events) | Windows classic with the profile | 559,673 | 0.176 | 2.550 | 0.031 | 0.456 |
| `` `tx` bahamas `` (21 events) | FortiGate traffic with the profile | 1,120,630 | 0.169 | 2.286 | 0.015 | 0.204 |

**Full expansion.** A `tx` search with no narrowing word expands every compact event in range: a field
comparison, a tag or a `stats` with no keyword on a source without a field profile, measured in
[Field and Tag Searches Through `tx` on a Source Without a Field Profile](#field-and-tag-searches-through-tx-on-a-source-without-a-field-profile).

**Compiled alerts.** An alert saved on the **Alerts** page runs as native SPL: a prefilter of the
template hashes that carried its words when it was compiled, then `tenx-inflate`, with no Python at
run time (see [Save-time alert compilation](https://github.com/log-10x/splunk-app/blob/main/SAVE_TIME_ALERTS.md)).
Recompile Compiled Alerts compiles it again after a Consume KV run that stores a new template, at a
run every 15 minutes when a template or another input of the compile changed, and at least once a
day. Alerts with a keyword, saved through the **Alerts** page's endpoint on the sets without a profile
and run ad hoc five times each, against the same search on the raw index (medians of runs 2 to 5);
each returned the same events as the raw search. The compiler reads a field name that contains a dot as
a search term, so `kubernetes.container_name=cart` compiled with a prefilter of the templates that
carry `cart`:

| Set | Alert search | Raw s | Compiled alert s | Events read, raw and compiled | Events |
|---|---|---|---|---|---|
| Application, 197,430 | `action` | 0.169 | 0.456 | 20 and 160 | 20 |
| Application, 197,430 | `kubernetes.container_name=cart` | 0.637 | 10.436 | 39,914 and 39,927 | 39,292 |
| Windows, 8,311 | `account` | 0.170 | 0.561 | 20 and 28 | 20 |
| Windows, 199,464 | `anonymous` | 0.173 | 0.560 | 24 and 24 | 24 |

#### Field and Tag Searches Through `tx` on a Source Without a Field Profile

These figures are for sources without a field profile, whose compact events are indexed as
`tenx_encoded`. A field comparison, a tag or a `stats` through `tx` there selects every compact event
in range (see [How `tx` Chooses the Events to Expand](#how-tx-chooses-the-events-to-expand)), where
Splunk reads only the raw events that hold the index terms of the comparison, and the ratio follows
the events read. A field profile on the Receiver, with the compact events indexed under their original
sourcetype, is the setup under which the same searches run as typed, without `tx`, as measured in
[Sources with a Field Profile, Searched as Typed](#sources-with-a-field-profile-searched-as-typed).

Field, tag and `stats` searches through `tx`, on sources without a field profile. Every row returned
the same number of events and of results on both sides:

| Set | Search | Raw s | `tx` s | `tx` / raw | Events read, raw and `tx` |
|---|---|---|---|---|---|
| Application, 197,430 | `kubernetes.container_name=cart` | 0.601 | 17.785 | 29.6 | 39,914 and 197,430 |
| Application, 197,430 | `\| stats count by kubernetes.container_name` | 1.031 | 13.706 | 13.3 | 197,430 and 197,430 |
| Application, 197,430 | `\| timechart span=1d count by kubernetes.container_name` | 1.103 | 14.457 | 13.1 | 197,430 and 197,430 |
| Windows, 8,311 | `tag=authentication action=failure` | 0.279 | 5.660 | 20.3 | 178 and 8,311 |
| Windows, 8,311 | `EventCode=4663` | 0.629 | 6.041 | 9.6 | 7,649 and 8,311 |
| Windows, 8,311 | `\| stats count by EventCode` | 0.435 | 3.350 | 7.7 | 8,311 and 8,311 |
| Windows, 199,464 | `tag=authentication action=failure` | 0.568 | 103.495 | 182 | 4,272 and 199,464 |
| Windows, 199,464 | `EventCode=4663` | 12.258 | 111.508 | 9.1 | 183,576 and 199,464 |
| Windows, 199,464 | `\| stats count by EventCode` | 6.574 | 50.673 | 7.7 | 199,464 and 199,464 |
| Windows, 199,464 | `\| timechart span=1d count by EventCode` | 6.787 | 51.201 | 7.5 | 199,464 and 199,464 |

Compiled alerts with a field condition and no keyword, on sources without a field profile, measured
as the keyword alerts above. Such an alert has no prefilter: each run expands every compact event of
its sourcetype in range, and the Alerts page flags it for review when it is saved. Each returned the
same events as the raw search:

| Set | Alert search | Raw s | Compiled alert s | Events read, raw and compiled | Events |
|---|---|---|---|---|---|
| Windows, 8,311 | `EventCode=4625` | 0.194 | 3.556 | 50 and 8,311 | 50 |
| Windows, 199,464 | `EventCode=4625` | 0.286 | 72.816 | 1,200 and 199,464 | 1,200 |

On a source with the field profile, indexed under its original sourcetype, the Alerts page compiles
the same alert as the search typed: `EventCode=4625` on the 559,673 classic Windows events compiled to
`index=m_wincl_10x EventCode=4625` and took 0.7 s, as the same search on raw, with no events on either
side, as the set has no event 4625. In the same run, the 199,464-event alert above read 199,464
events in 72.0 s.

Every event through `tx`, no narrowing word, by set size, from the runs of
[Measured at 559,673 Events](#measured-at-559673-events-on-splunk-cloud-platform) and
[Measured at 1,120,630 FortiGate Events](#measured-at-1120630-fortigate-events-on-splunk-cloud-platform).
The 559,673-event and 1,120,630-event sets carry a profile and were searched through `tx` here to
measure full expansion:

| Search | Set | Events | Raw s | `tx` s | Raw s / 100k | `tx` s / 100k |
|---|---|---:|---:|---:|---:|---:|
| `` `tx` \| stats count by EventCode `` | Windows XML, `tenx_encoded` | 8,311 | 0.435 | 3.350 | 5.234 | 40.308 |
| `` `tx` \| stats count by EventCode `` | Windows XML copied, `tenx_encoded` | 199,464 | 6.574 | 50.673 | 3.296 | 25.405 |
| `` `tx` \| stats count `` | Windows classic with the profile | 559,673 | 2.048 | 227.116 | 0.366 | 40.580 |
| `` `tx` \| stats count `` | FortiGate traffic with the profile | 1,120,630 | 1.494 | 291.915 | 0.133 | 26.049 |

The time grew with the set, at 0.25 to 0.41 milliseconds per event on this node.

A click on an Overview row of a source indexed as `tenx_encoded` opens such a search,
``index=<index> sourcetype::<sourcetype> `tx` ``, over the 15 minutes up to that source's newest event
in the page's range. A row of a source indexed under its original sourcetype opens the same window as
typed, without `tx`.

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

Processor time on sources without a field profile, through `tx` and as compiled alerts. The
application mix has one keyword, one field comparison and one `stats`, and ran in both runs:

| Mix, on sources without a field profile | Passes, raw and compact | splunkd CPU-s per pass, raw and compact | Host CPU-s per pass, raw and compact |
|---|---|---|---|
| Application, through `tx`: `action`, `kubernetes.container_name=cart`, `\| stats count by kubernetes.container_name` (first run) | 81 and 4 | 0.137 and 35.761 | 1.148 and 26.836 |
| The same application mix (second run) | 76 and 4 | 0.083 and 39.034 | 1.688 and 30.333 |
| The six compiled alerts of the two alert tables above (first run) | 66 and 4 | 0.872 and 68.250 | 1.335 and 36.856 |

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
what the prefilter stored on the job. On the trial, `_audit` listed for `` `tx` EventCode=4670 `` and
`` `tx` | stats count by EventCode `` the search and its three subsearch jobs, each of which scanned no
event and took 0.30 to 0.34 s, and for `` `tx` barney `` the search and one `tstats` job.

#### Sizing a Search

A search that reads compact events as indexed took 0.20 to 1.10 times the raw time in the tables
above: 0.20 for `| stats count by EventCode` on the 559,673 classic Windows events, and 1.10 for
`tstats` by `tenx_sourcetype` against `sourcetype`. It reads nothing from the template store.

The time of a `tx` search is a part per search plus the events its prefilter selects times a time per
event:

- **Per search.** A `tx` saved search that read no event took 2.1 to 2.3 s, of which 1.5 s was the
  subsearch where the prefilter runs (the job's `dispatch.evaluate.search`). Searches that expanded 20
  to 24 events took 2.2 to 3.6 s.
- **Events selected.** The events read on the compact side (`scanCount`). They follow the words: in the
  tables, a word read 1.0 to 9 times the events that hold it, and a field comparison or a tag every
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

  A word with a kept answer reads only the records stored since. Only searches by admin and sc_admin
  read and keep the answers: the first search of a word by admin or sc_admin each day reads every
  template record, as in the "no kept answer" row (2.37 s at 5,244 templates, 7.12 s at 405,244), and
  their later searches of that word that day take the kept answer (1.76 s and 1.69 s). A search by
  another role reads every template record for each word, as in the "no kept answer" row. The "Keep
  Template Answers" search, which ships unscheduled, keeps the answers of the words every role searches
  once it is scheduled (see [Background Searches](#background-searches)).
  A full pass of Recompile Compiled Alerts reads every template record once for each distinct word of
  the compiled alerts; a word with a complete kept answer reads none, and the pass reads the records
  stored in the last day once.

The per-event figures come from one node; how the expansion divides across several indexers was not
measured. On the Splunk Enterprise node with 16 vCPU, full expansion took 0.147 ms per event on
FortiGate traffic and 0.262 ms on classic Windows events (see
[Measured at 40,327,272 Events per Side](#measured-at-40327272-events-per-side-on-splunk-enterprise)).
For a daily volume, the events a search selects are the events in its time range that its words
select: the Windows XML sets average 1,295 bytes of raw text per event, the classic Windows set 1,072,
FortiGate traffic 535 and the application set 1,088.

#### Events Scanned

The events each measured search read on each side (the job's `scanCount`, median of the measured
runs). The first table counts events, and the second gives the bytes each job read; Splunk's
activity-based terms weight a search by the GB it scans and do not say whether those GB are measured
compressed or uncompressed. On these sets, a search typed on a set with the field profile read no more events than the raw
search, a word through `tx` read the events of the templates that carry it, and a field comparison or
a tag through `tx` read every compact event in range. A `tx` field search reads every compact event
in range because the compact text carries the field's value without its name, so Splunk has no index
term for the comparison and the prefilter, with `field_narrowing` set to `false` as shipped, selects
by words only; on a set with the profile the field is an indexed field of the event, and Splunk reads
only the events whose index terms match.

| Set | Search | Compact side | Events scanned, raw | Events scanned, compact |
|---|---|---|---|---|
| Application, 197,430 | `info` | `tx` | 56,353 | 126,041 |
| Application, 197,430 | `action` | `tx` | 20 | 160 |
| Application, 197,430 | `kubernetes.container_name=cart` | `tx` | 39,914 | 197,430 |
| Application, 197,430 | `kubernetes.container_name=cart cart` | `tx` | 39,914 | 39,927 |
| Application, 197,430 | `\| stats count by kubernetes.container_name` | `tx` | 197,430 | 197,430 |
| Application, 197,430 | `\| timechart span=1d count by kubernetes.container_name` | `tx` | 197,430 | 197,430 |
| Application, 197,430 | `\| tstats count by host source` | `tstats` | 197,430 | 197,430 |
| Application, 197,430 | `\| tstats count by sourcetype` (`by tenx_sourcetype` on the compact side) | `tstats` | 197,430 | 197,430 |
| Application, 197,430 | `kubernetes.container_name=cart` | compiled alert | 39,914 | 39,927 |
| Application, 197,430 | `action` | compiled alert | 20 | 160 |
| Application with the profile | `action` | `tx` | 20 | 181 |
| Application with the profile | `kubernetes.container_name=cart` | as typed | 39,914 | 39,292 |
| Application with the profile | `\| stats count by kubernetes.container_name` | as typed | 197,430 | 197,430 |
| Windows, 8,311 | `images` | `tx` | 1,894 | 2,043 |
| Windows, 8,311 | `account` | `tx` | 20 | 28 |
| Windows, 8,311 | `EventCode=4663` | `tx` | 7,649 | 8,311 |
| Windows, 8,311 | `EventCode=4663 4663` | `tx` | 7,649 | 7,649 |
| Windows, 8,311 | `tag=authentication action=failure` | `tx` | 178 | 8,311 |
| Windows, 8,311 | `\| stats count by EventCode` | `tx` | 8,311 | 8,311 |
| Windows, 8,311 | `\| timechart span=1d count by EventCode` | `tx` | 8,311 | 8,311 |
| Windows, 8,311 | `\| tstats count by host source` | `tstats` | 8,311 | 8,311 |
| Windows, 8,311 | `\| tstats count by sourcetype` (`by tenx_sourcetype` on the compact side) | `tstats` | 8,311 | 8,311 |
| Windows, 8,311 | `EventCode=4625` | compiled alert | 50 | 8,311 |
| Windows, 8,311 | `account` | compiled alert | 20 | 28 |
| Windows, 199,464 | `images` | `tx` | 45,456 | 46,921 |
| Windows, 199,464 | `anonymous` | `tx` | 24 | 24 |
| Windows, 199,464 | `EventCode=4663` | `tx` | 183,576 | 199,464 |
| Windows, 199,464 | `EventCode=4663 4663` | `tx` | 183,576 | 183,576 |
| Windows, 199,464 | `tag=authentication action=failure` | `tx` | 4,272 | 199,464 |
| Windows, 199,464 | `\| stats count by EventCode` | `tx` | 199,464 | 199,464 |
| Windows, 199,464 | `\| timechart span=1d count by EventCode` | `tx` | 199,464 | 199,464 |
| Windows, 199,464 | `\| tstats count by host source` | `tstats` | 199,464 | 199,464 |
| Windows, 199,464 | `\| tstats count by sourcetype` (`by tenx_sourcetype` on the compact side) | `tstats` | 199,464 | 199,464 |
| Windows, 199,464 | `EventCode=4625` | compiled alert | 1,200 | 199,464 |
| Windows, 199,464 | `anonymous` | compiled alert | 24 | 24 |
| Windows 199,464 with the profile | `EventCode=4625 \| stats count by user` | as typed | 1,200 | 1,200 |
| Windows 199,464 with the profile | `tag=authentication action=failure` | as typed | 4,272 | 4,272 |
| Windows 199,464 with the profile | `tag=authentication action=failure` | `tx` | 4,272 | 199,464 |
| Windows 199,464 with the profile | `\| tstats summariesonly=false count from datamodel=Authentication by Authentication.action` | `tstats` | 4,272 | 4,272 |
| Windows 199,464 with the profile | `\| tstats summariesonly=false count from datamodel=Change by All_Changes.object_category All_Changes.action` | `tstats` | 199,464 | 199,464 |

Bytes read per search, in one run on the same stack, on the two sets indexed
under their original sourcetype with their field profile: the job's `scanCount`, Splunk's job property
`searchTelemetry.perf.bytes_read` and the run time. On a search over every event, `bytes_read`
equalled the index's `rawSize` in `dbinspect`, the events' text before compression. The tag search
returned no events on any side, as the stack's CIM index macros named the Windows XML indexes only:

| Set | Search | Raw | Compact, typed | Compact, through `tx` |
|---|---|---|---|---|
| Windows classic, 559,673 | `barney` | 20 events, 18,860 bytes, 0.9 s | | 55 events, 11,239 bytes, 3.6 s |
| Windows classic, 559,673 | `EventCode=4670` | 2,673 events, 2,244,064 bytes, 1.3 s | 2,673 events, 568,576 bytes, 0.7 s | 559,673 events, 112,621,574 bytes, 415.1 s |
| Windows classic, 559,673 | `Keywords="Audit Failure"` | 826 events, 517,590 bytes, 1.3 s | 826 events, 102,182 bytes, 0.7 s | 559,673 events, bytes not reported, 410.2 s |
| Windows classic, 559,673 | `tag=authentication action=failure` | 43,983 events, 65,350,752 bytes, 3.1 s | 43,983 events, 10,296,883 bytes, 2.6 s | 559,673 events, 112,621,574 bytes, 412.5 s |
| Windows classic, 559,673 | `\| stats count by EventCode` | 559,673 events, 599,999,157 bytes, 11.7 s | 559,673 events, 112,621,574 bytes, 2.7 s | 559,673 events, 112,621,574 bytes, 247.8 s |
| Windows classic, 559,673 | `\| tstats count by sourcetype host` | 559,673 events, 0 bytes, 0.7 s | 559,673 events, 0 bytes, 0.7 s | |
| FortiGate traffic, 1,120,630 | `bahamas` | 21 events, 10,455 bytes, 0.7 s | | 21 events, 4,029 bytes, 3.0 s |
| FortiGate traffic, 1,120,630 | `dstport=123` | 47,739 events, 24,340,337 bytes, 1.3 s | 47,739 events, 9,888,646 bytes, 1.3 s | 1,120,630 events, 260,454,097 bytes, 359.6 s |
| FortiGate traffic, 1,120,630 | `action=close` | 17,221 events, 12,029,626 bytes, 1.3 s | 17,221 events, 4,575,876 bytes, 0.7 s | 1,120,630 events, 260,454,097 bytes, 354.1 s |
| FortiGate traffic, 1,120,630 | `\| stats count by action` | 1,120,630 events, 599,999,785 bytes, 5.9 s | 1,120,630 events, 260,454,097 bytes, 4.2 s | 1,120,630 events, 260,454,097 bytes, 289.2 s |
| FortiGate traffic, 1,120,630 | `\| tstats count by sourcetype host` | 1,120,630 events, 0 bytes, 0.7 s | 1,120,630 events, 0 bytes, 0.7 s | |

Typed on the compact index, each search read the events it read on raw and 0.16 to 0.43 of its bytes.
A word through `tx` read fewer bytes than raw on both sets. A field comparison, a tag or a `stats`
through `tx` read every compact event, and, where Splunk reported its bytes, every byte of the compact
index.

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
  Each start sends again the template records of the templates its events use, counted by Splunk
  like other data (see [Template Records at Each Receiver Start](#template-records-at-each-receiver-start)).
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

With the events indexed under their original sourcetype, as
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype)
describes, the same two searches without `tx` returned the raw events' counts on the Splunk Cloud
Platform 10.8 check in [Sources and Routes](#sources-and-routes).

### Sources and Routes

How the original sourcetype, the attached fields and the event time reach a compact event, by route:

| Route | Where the Receiver runs | How `tenx_sourcetype` and the attached fields arrive | `_time` of a compact event |
|---|---|---|---|
| Fluent Bit or Fluentd to the HTTP Event Collector ([Fluent Bit Beside the Receiver](#fluent-bit-beside-the-receiver)) | Beside the forwarder; with Fluent Bit, in its network | As HEC indexed fields: with Fluent Bit, the `splunk` output's `event_field` and the event's `fields` | The first timestamp in the original line, or the time Splunk indexed it when the line has none |
| Heavy forwarder file destination ([Receiver Beside a Heavy Forwarder](#receiver-beside-a-heavy-forwarder)) | On the heavy forwarder's host | `[tenx-record-unwrap]` on the heavy forwarder, from each line | The time the heavy forwarder gave the raw event, marked `tenx_time=sender` |
| Universal Forwarder relay lines ([Universal Forwarder Relay Lines](#universal-forwarder-relay-lines)) | Beside Fluent Bit, which writes the files a Universal Forwarder reads | `[tenx-relay-line]` and `[tenx-record-unwrap]` on the indexer or heavy forwarder that parses them | The line's time, marked `tenx_time=sender` |

Sources checked against the same events indexed raw, on Splunk Enterprise 10.4.3 and Splunk Cloud
Platform 10.7 and 10.8 (results in the
[listing's checks](https://github.com/log-10x/splunk-app/blob/main/splunkbase/LISTING.md#checks-run-on-this-package)):

| Source | Add-on | Through `tx` | CIM data models on compact events under the original sourcetype |
|---|---|---|---|
| Windows Security, rendered XML (`XmlWinEventLog`) | Splunk Add-on for Microsoft Windows 12.0.0 | Original text, and the add-on's search-time fields | Authentication, Change; Endpoint (Processes) field by field through `tstats` on Splunk Cloud Platform 10.8.0.2 (see [Indexing CPU and Index Size](#indexing-cpu-and-index-size)) |
| Windows Security, classic text (`WinEventLog:Security`) | Splunk Add-on for Microsoft Windows 12.0.0 | Original text, and the add-on's search-time fields | Authentication, Change, Endpoint (Processes) |
| FortiGate | Fortinet FortiGate Add-on for Splunk 1.6.10 | Original text, and the add-on's search-time fields | Network_Traffic |
| AWS CloudTrail | Splunk Add-on for AWS 8.3.1 | Original text, and the add-on's search-time fields | Searched through `tx` |

The data models read compact events accelerated or not, and through `tstats`, once the four steps of
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype) are
done. Two checks ran on Splunk Cloud Platform trial stacks of one node each, with the props line of
step 3 set through the REST API as sc_admin:

- **Splunk Cloud Platform 10.7.0.5**, app 1.3.0, CIM 8.8.0, the Windows add-on 12.0.0 and the
  FortiGate add-on 1.6.10: 299,196 Windows Security events in XML, 1,000,000 as classic text and
  1,000,000 FortiGate events, each indexed raw and compact. Every table of the Authentication, Change,
  Endpoint Processes and Network_Traffic data models is equal to raw.
- **Splunk Cloud Platform 10.8.0.2**, app 1.3.5, CIM 8.9.0 and the Windows add-on 12.0.0: 199,464
  Windows Security events in XML (8,311 events copied 24 times with shifted times and record ids),
  made compact by Receiver 1.1.183 with the `windows-security-xml` profile, shaped by the Fluent Bit
  filters of step 2 and sent through the HTTP Event Collector. Searched without `tx`, the compact
  events returned the same counts as the raw events:
  `tag=authentication action=failure`, 2,400 events on both; `EventCode=4625 | stats count by user`,
  50 rows on both; `tstats summariesonly=false` over the Authentication data model, 3,696 events on
  both, and over the Change data model, 8,448 events on both. The search times are in
  [Search Cost on Compact Events](#search-cost-on-compact-events).

Acceleration was measured on Splunk Enterprise 10.6.2.5, one node with 16 vCPU on 8 cores, with app
1.3.15, CIM 8.8.0, the Windows add-on 12.0.0 and the FortiGate add-on 1.6.10, on the indexes of
[Measured Against Raw With the Same Fields Indexed](#measured-against-raw-with-the-same-fields-indexed-on-splunk-enterprise):
4,477,384 classic Windows Security events a side for Authentication and Change, and 8,965,040
FortiGate traffic events a side for Network_Traffic. Each model was accelerated from empty on the raw
index and then on the compact index, with the model's index macro naming that index alone. The
events are from 2016, so `acceleration.earliest_time` was set back to cover them, and the
acceleration ran every minute (`cron_schedule = * * * * *`) during the build. A build ended when the
`summariesonly=true` count equalled the events in the model with `summary.complete` at 0.99 or more on
two polls in a row, or when that count stayed equal to the events for 180 s; Authentication on both
sides and Network_Traffic on raw ended by the second rule, with `summary.complete` at 0.0, 0.0 and
0.2495. Summary bytes are those of the model's summary folders on disk:

| Model | Side | Events in the model | Build s | Summary bytes per event |
|---|---|---:|---:|---:|
| Authentication | Raw | 1,888 | 104.0 | 203.6 |
| Authentication | Compact | 1,888 | 124.7 | 203.6 |
| Change | Raw | 1,538,680 | 311.0 | 52.8 |
| Change | Compact | 1,538,680 | 290.3 | 52.8 |
| Network_Traffic | Raw | 8,965,040 | 290.3 | 80.2 |
| Network_Traffic | Compact | 8,965,040 | 269.6 | 60.0 |

Each model had eight searches: a total, a count by each of six fields, and one detection. Each was
compared row for row, `summariesonly=true` against `summariesonly=false` on each side and compact
against raw with each, and each model's total with `summariesonly=true` against the count taken with
acceleration off: 102 comparisons, every result set equal. The detections, each a `tstats` with a
`where`, a `by` and a `| where`, are successful logons by source and destination with more than one
user (25 rows), account management changes by user, destination and action with a count over 10
(23,048 rows), and blocked traffic by source and destination with more than one destination port (129
rows). With `summariesonly=true` they took 0.08 s on raw and 0.08 s compact, 0.44 s and 0.43 s, and
0.62 s and 0.62 s; with `summariesonly=false`, 0.45 s and 0.45 s, 0.91 s and 0.90 s, and 1.07 s and
1.12 s. The acceleration processes used 10.7 CPU-s on raw and 148.3 compact for Authentication, 262.9
and 223.9 for Change, and 350.2 and 234.8 for Network_Traffic (`_introspection`); the whole machine
used 758.5 box CPU-s over the 473.7 s of the raw builds and 724.5 over the 311.4 s of the compact
builds.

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

Measured on a Splunk Cloud Platform 10.8.0.2 trial with the Windows add-on 12.0.0 and CIM 8.9.0, three
indexes of raw Windows Security events were read once without the app installed and once with app
1.3.12: 199,464 Windows Security XML events and the 382 XML events of Splunk's attack_data samples,
each under source `XmlWinEventLog:Security`, and 559,673 classic Windows Security events under
`WinEventLog:Security`. Each read took every event's `EventCode` and 15 CIM fields (`dest`, `src`,
`src_nt_domain`, `src_subject_security_id`, `vendor_privilege`, `user`, `src_user`, `action`,
`signature_id`, `dvc`, `dest_nt_domain`, `status`, `object_category`, `tag` and `eventtype`), and the
rows of the Authentication, Change and Endpoint.Processes data models over each index through
`tstats summariesonly=false`, all time, with the three indexes added to the CIM index macros. Each of
these 12 tables was reduced to its events, its distinct rows and two sums of the SHA-256 of each row,
and all 12 are equal with and without the app. The measurement covers these sources with this add-on version.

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
of 5156 or 5157 takes `app` from the add-on's lookups. The wide list attaches every source field; the
shipped profile attaches `IpAddress` and `TargetDomainName`. Raw events are never indexed as
`tenx_encoded`, so the rule does not run on them. The class name sorts after
`00_tenx_unwrap` and before `tenx_type`, so the rule reads the source the unwrap sets on the file routes
and runs before the event takes its original sourcetype.

Measured on Splunk Enterprise 10.6.2.5, one node, with the Windows add-on 12.0.0, CIM 8.8.0 and app
1.3.13: 475 Windows Security XML events of event codes 4624, 4634, 4656, 4658, 4670, 4672, 4673,
4688, 4689, 4690, 4703, 4798, 4957, 5152, 5156 and 5158, indexed raw and compact with the wide list
without its 4 event 1102 fields (114 entries). Searched as typed and through `tx`, each of the 475
compact events has the same values as its raw event for 12 fields: `dest`, `src`, `user`, `action`, `dest_port`, `src_port`,
`process_path`, `dest_ip`, `src_ip`, `app`, `rule` and `protocol_version`.
`EventCode=5156 dest="10.0.1.12"` returns 58 events on the raw index and 58 on the compact index, and
`tstats` over the indexed `dest` counts 58. The bytes `license_usage.log` records for each index equal
the event text bytes sent: 562,876 raw, 137,026 compact and 94,651 for the template records, so the
fields the rule writes add no licence bytes. The measurement covers these event codes with this
add-on version.

Measured on a Splunk Cloud Platform 10.8.0.2 trial with the Windows add-on 12.0.0, CIM 8.9.0 and app
1.3.14, for 11 of those fields, all but `protocol_version`: on the same 475 events with the same
114-entry list, 0 of 475 compact events differ from their raw events, searched as typed and through
`tx`. On the 382 events of [Detections on Compact Events](#detections-on-compact-events), 38 event
codes from 1100 to 5447, compact with the wide list without its twelve `System` and original-name
fields (118 entries), 0 of 382 differ, as typed and through `tx`.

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
on expanded events. `linecount` and `punct` are computed by Splunk from the compact text it indexes,
so on expanded events they differ from the raw event's.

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
| FortiGate | Without a syslog header before `date=`, the line's own date and time, from its two fields `date=` and `time=`: equal to the raw event's on every FortiGate event of the [Splunk Cloud Platform](#splunk-cloud-platform) check. With a syslog header before `date=` (`Aug 01 00:00:24 192.168.250.1 date=2016-08-01 time=00:00:24 ...`), the header's month, day and time, which carry no year: on 1,378,073 of 1,378,073 compact events of the Boss of the SOC v1 FortiGate sets in [Measured Licence Reduction by Source](#measured-licence-reduction-by-source), written in 2016 and processed by the Receiver in 2026, the year is 2026, and on the 7,047 whose header differs from `time=` by a second, the time is the header's |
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
Through `tx`, such a search reads every compact event in range: in one run on Splunk Cloud Platform
10.8.0.2 that also read the bytes of each job, `EventCode=4670` over 559,673 classic Windows events
took 415.1 s through `tx`, 0.7 s typed and 1.3 s on raw (see [Events Scanned](#events-scanned)).
The medians of five runs on the same node are in
[Measured at 559,673 Events](#measured-at-559673-events-on-splunk-cloud-platform). The report does not read the profiles;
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

The report of release 1.2.2 was checked on Splunk Enterprise 10.4.3 with the Windows add-on 12.0.0,
the AWS add-on 8.3.1, the FortiGate add-on 1.6.10 and CIM 8.8.0, on 117 saved searches, 18 of them
ESCU detections, and two dashboards over Windows Security, CloudTrail and FortiGate events, each run
on the same events raw and compact as `tenx_encoded`; the results are in the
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

Measured on one host with Splunk Enterprise 10.6.2.5: an indexer with app 1.3.15, and a second
instance as the heavy forwarder with the app's `_indexers` package, beside it Receiver 1.1.183 and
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

Checked on Splunk Cloud Platform 10.7.0.5: upgrade installs of the app, and a run with CIM 8.8.0,
the Windows add-on 12.0.0 and the FortiGate add-on 1.6.10 over 299,196 Windows Security events in
XML, 1,000,000 as classic text and 1,000,000 FortiGate events, each indexed raw and compact. Every
table of the Authentication, Change, Endpoint Processes and Network_Traffic data models is equal to
raw, and through `tx` the text, time, host and source of every Windows XML and FortiGate event equal
the raw event's. The listing's screenshots come from this run. A second run, on Splunk Cloud Platform
10.8.0.2, searched compact Windows Security events under their original sourcetype without `tx` (see
[Sources and Routes](#sources-and-routes)). On both, the `props.conf` line of
[Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype) was set
through the REST API as sc_admin, as its step 3 describes.

Checked on Splunk Cloud Platform 10.8.0.2 with Receiver 1.1.183: 8,311 Windows Security events in
XML and 197,430 OpenTelemetry demo lines, each indexed raw and compact, and 199,464 Windows events
with the Windows XML field profile, indexed compact. Every compact event is indexed and
expands through `tx`, none refused, and the 199,464 profile events are indexed as `XmlWinEventLog`
with `EventCode` indexed on every one.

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
expanded line is the original line. Splunk computes `linecount` and `punct` from the compact text it
indexes, so on expanded events they differ from the raw event's. The template records that rebuild
the lines stay in the `tenx_dml` index; [Keeping History Readable](#keeping-history-readable) covers
how long to keep them.

Checked line by line against the same events indexed raw: through `tx`, every Windows Security XML
and FortiGate event of the [Splunk Cloud Platform](#splunk-cloud-platform) run returns its original
text, time, host and source, and 5,000 of 5,000
application log lines return equal to their originals through the HTTP Event Collector event and raw
endpoints and a file input.

### What Splunk Counts

Every event the Receiver puts in an index, and what Splunk's `license_usage.log` recorded for it:

| Event | Written by | Index and sourcetype | Counted | Measured |
|---|---|---|---|---|
| Compact event, `~<hash>,<values>` | The Receiver, through the forwarder | The target index, `tenx_encoded` or the original sourcetype | Its compact text | 74,338,244 bytes, the size of the compact text, on Splunk Enterprise 10.4.3 (the Universal Forwarder row of [Measured Licence Reduction by Source](#measured-licence-reduction-by-source)) |
| Fields the Receiver attaches, as HTTP Event Collector indexed fields | The forwarder, with the compact event | The compact event's | No bytes, in `license_usage.log` | On Splunk Cloud Platform 10.8.0.2, 112,621,574 bytes for 559,673 compact classic Windows events with 40 attached fields and 260,454,097 bytes for 1,120,630 FortiGate events with 51, each the byte count of the event text sent |
| Fields in a relay line's `meta`, and `tenx_sourcetype` and `tenx_time` set at parsing | The instance that parses the relay line | The compact event's | No bytes, in `license_usage.log` | On Splunk Cloud Platform 10.8.0.2, 10,000 Windows Security XML events as relay lines parsed on the indexer: 2,404,444 bytes with 6,377,859 bytes of field text in `meta` and 2,404,444 without, each the byte count of the event text (see [Universal Forwarder Relay Lines](#universal-forwarder-relay-lines)) |
| Template record, `{"templateHash":...,"template":...}` | The Receiver, once per template after each start | `tenx_dml`, `tenx_dml_raw_json` | Its whole text | 3,194,224 bytes for 2,988 records, on Splunk Enterprise 10.4.3 (the same row) |
| Event sent as text | The Receiver, for an event it does not make compact (see [Events Sent as Text](#events-sent-as-text)) | As for a compact event | Its whole text | Not measured apart; see [Events Sent as Text](#events-sent-as-text) |

The app itself writes no event into any index. The template store, the template records Consume KV did not
store, its load checkpoint, the `tx` word cache and the list of searched words it keeps current are
the KV store collections `tenx_dml`, `tenx_dml_refused`, `tenx_kv_state`, `tenx_dict_cache` and
`tenx_dict_warm`; the
replay macros and the compiled alerts are configuration. The reduction in
[Measured Licence Reduction by Source](#measured-licence-reduction-by-source) comes from the compact
events and the template records, both counted in full.

### Indexing CPU and Index Size

Measured on the trial stack of [Measured on Splunk Cloud Platform](#measured-on-splunk-cloud-platform).
Half of the Windows Security set of 199,464 events went in over the HTTP Event Collector at 500 events
per second, in arms of 49,866 events, each arm into its own new index, three kinds twice in the order
raw, compact, compact with the profile, compact with the profile, compact, raw, with 90 seconds idle
before each arm and after the last. CPU comes from `_introspection` and from `metrics.log`'s pipeline
lines, net of the idle periods' mean:

| Kind | Events | splunkd CPU-s per 1,000 events | Host CPU-s per 1,000 events | Pipeline CPU-s per 1,000 events | Licence bytes |
|---|---|---|---|---|---|
| Raw | 99,732 | 0.087 | 0.205 | -0.020 | 129,124,364 |
| Compact | 99,732 | 0.082 | 0.155 | -0.010 | 23,994,824 |
| Compact with the profile | 99,732 | 0.128 | -0.033 | 0.011 | 23,994,824 |

At this rate the differences between the three kinds are inside the variation between idle periods:
the host's idle periods ranged from 0.138 to 0.322 cores and its arms from 0.177 to 0.273, and the
host figure for the profile arms is below idle. The run does not separate the indexing CPU of the
three kinds.

Index size on disk from `dbinspect`. `roll-hot-buckets` returned HTTP 404 on this stack, so every size
is of hot buckets as indexed. The 8,311-event set has no copies; the 49,866-event arms are copies of
those events with shifted times and record ids:

| Events | Raw | Compact | Compact with the profile |
|---|---|---|---|
| 8,311 | 2.684 MB | 1.781 MB | 3.863 MB |
| 49,866, first arm | 7.172 MB | 5.395 MB | 12.879 MB |
| 49,866, second arm | 6.797 MB | 5.793 MB | 12.723 MB |

Index size by the fields attached, in a second run. The same 8,311 Windows Security XML events, with
no copies, went into six new indexes on the same stack, each kind once: raw, compact with no attached
fields, and compact with four sets of `compactFields` from `windows-security-xml.yaml`. Sizes are of
hot buckets as indexed, from `dbinspect`. The same raw events took 2.684 MB in the first run (the
table above) and 2.508 MB in this one, and the shipped profile 3.863 and 3.762 MB:

| Attached fields | Fields per event | Size on disk, second run |
|---|---|---|
| Raw events | | 2.508 MB |
| Compact, `tenx_sourcetype` only | 0 | 1.793 MB |
| `EventCode`, `Computer`, `Keywords`, `Status`, `TargetUserName`, `SubjectUserName` | 4.1 | 1.848 MB |
| The six above and `Name` | 5.1 | 1.766 MB |
| The profile without `ObjectName`, `ObjectType`, `event_time`, `process` and `Task` | 11.1 | 1.977 MB |
| The profile as shipped, 42 fields | 15.9 | 3.762 MB |

On every set with attached fields, `tag=authentication action=failure`, `EventCode=4625 | stats count by user`
and `tstats` over the Authentication and Change data models, searched without `tx`, returned the raw
events' results. Field by field, the Authentication (19 fields), Change (16) and Endpoint.Processes (11)
tables were equal to raw with the shipped profile and with the profile without the five entries. With
six or seven fields, 11 Authentication fields, 5 Change fields and 8 Endpoint.Processes fields differed
from raw. The five entries feed the Endpoint Filesystem and Registry fields and event 5154's
`creation_time`, and `process` repeats `ProcessName`. Without `ObjectName` attached, a search by
`ObjectName` on 4663 events, such as a file hunt, takes `tx`.

Index size of four sets with their profiles, from `dbinspect` on the same stack,
hot buckets as indexed, buckets with their index files. No data model acceleration summary
existed on the stack:

| Set | Events | Raw | Compact | Compact with the profile |
|---|---:|---:|---:|---:|
| Application logs | 197,430 | 26.742 MB | 14.480 MB | 15.031 MB |
| Windows Security XML, copied | 199,464 | 23.555 MB | 20.953 MB | 44.340 MB |
| Windows Security as classic text, 40 attached fields | 559,673 | 95.449 MB | | 78.246 MB |
| FortiGate traffic, 51 attached fields | 1,120,630 | 137.051 MB | | 214.109 MB |

The attached fields are the profile's `compactFields` list. To attach a smaller set, mount an edited
copy of the profile in a folder under `/etc/tenx/config/pipelines/run/fields/` in the Receiver's
container and name its path on the Receiver's launch line, such as
`@run/fields/site/windows-security-xml.yaml`.

On Splunk Enterprise 10.6.2.5, on the machine of
[Measured at 40,327,272 Events per Side](#measured-at-40327272-events-per-side-on-splunk-enterprise),
each index after its hot buckets were rolled to warm, from `dbinspect` and from `du` of the index's
folder:

| Index | Events | Buckets | Raw size (`dbinspect`) | Size on disk (`dbinspect`) | `du` bytes |
|---|---:|---:|---:|---:|---:|
| Windows classic, raw | 13,432,152 | 4 | 14,399,979,768 | 2,055.0 MB | 2,154,733,993 |
| Windows classic, compact, 40 attached fields | 13,432,152 | 3 | 2,697,733,317 | 1,753.1 MB | 1,838,215,877 |
| FortiGate traffic, raw | 26,895,120 | 4 | 14,399,994,840 | 2,870.9 MB | 3,010,281,527 |
| FortiGate traffic, compact, 51 attached fields | 26,895,120 | 7 | 6,250,898,328 | 4,376.8 MB | 4,589,231,092 |
| `tenx_dml`, template records of both sets (hot) | 2,223 | 1 | 2,517,539 | 0.9 MB | 873,404 |

The 199,464 Windows Security XML events of the sets above went three ways into indexes of their own
on the same machine through the HTTP Event Collector: raw, compact with the shipped profile, and compact with the
wide field list of [Compact Events Under the Original Sourcetype](#compact-events-under-the-original-sourcetype),
each from the Receiver reading the file through Fluent Bit's `tail` input. Template records were not
sent; they are the same for both lists. Bytes from `du` of each index's one bucket, by file kind, 180
seconds after it was rolled to warm, and the same again at 900 seconds:

| Arm | Event text bytes | Attached name::value bytes | rawdata | `.tsidx` | `merged_lexicon.lex` | `.data` | Bloom filter | Total | Total to raw |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Raw | 258,348,104 | | 7,686,875 | 14,455,808 | 4,457,913 | 701 | 632,167 | 27,233,703 | 1.000 |
| Compact, shipped profile (42 entries) | 48,089,024 | 121,988,544 | 8,089,971 | 26,036,122 | 9,727,105 | 10,160,137 | 1,231,945 | 55,245,518 | 2.029 |
| Compact, wide list (102 entries) | 48,772,232 | 170,173,440 | 8,782,251 | 27,342,919 | 9,829,738 | 10,137,315 | 1,239,127 | 57,331,588 | 2.105 |

Total includes small files not listed. After the roll, `dbinspect` gave 26.0 MB raw, 52.7 MB with the
shipped profile and 54.7 MB with the wide list. Before the roll, in hot buckets, the totals were
22,251,613 bytes raw, 44,293,653 with the shipped profile and 48,831,285 with the wide list.

On the same machine, the load of the 40,327,272 events a side, in 12 alternating windows of 6,721,212
events, from `/proc` around each window:

| Side | Event text bytes | HEC request bytes | Wall s | splunkd main process CPU-s | Per million events | splunkd child process CPU-s | Sender CPU-s | Box CPU-s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Raw | 28,799,974,608 | 35,786,808,816 | 306 | 1,738 | 43.1 | 443 | 246 | 2,393 |
| Compact | 8,948,631,645 | 45,112,851,093 | 640 | 2,343 | 58.1 | 539 | 851 | 3,704 |

The splunkd main process does the indexing; its child processes include the count searches each window
ran while it waited for its events, and box CPU includes the sender. The compact requests carry the
attached fields, which make them larger than the raw requests.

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
