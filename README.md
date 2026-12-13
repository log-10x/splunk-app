# Log10x App

[![License](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)

The open-source [Log10x](https://www.log10x.com/?utm_source=github&utm_medium=readme&utm_campaign=splunk-app&utm_content=hero) app searches, charts and alerts on [compact](https://doc.log10x.com/run/transform/#compact) events in Splunk. The 10x Receiver compacts each event before Splunk indexes it, and the app expands it back to its original line at search time, so every event stays indexed and searchable. With Receiver 1.1.183 and template records included, Splunk's `license_usage.log` on Splunk Cloud Platform 10.8.0.2 counted 81.0% less for 559,673 Windows Security events as classic text and 56.6% less for 1,120,630 FortiGate traffic events, against the same events indexed raw; [Measured Licence Reduction by Source](tenx-for-splunk/README.md#measured-licence-reduction-by-source) gives each set's bytes and how they were counted. On Splunk Enterprise 10.6.2.5, the same two sets replayed 24 times, 40,327,272 events and 28,799,974,608 bytes of raw text a side, were counted 81.25% and 56.59% less. Release 1.3.15 of the app was installed and checked on Splunk Enterprise 10.6.2.5, and earlier 1.3 releases on Splunk Enterprise 9.4 through 10.6 and on Splunk Cloud Platform 10.7 and 10.8; [Checks run on this package](splunkbase/LISTING.md#checks-run-on-this-package) names the Splunk version and the app package of each check. [Setup by Splunk Pricing Type](#setup-by-splunk-pricing-type) says how to set up 10x under ingest, activity-based and workload pricing.

> **Blog:** [Search compact logs in Splunk using the 10x app](https://www.log10x.com/blog/cutting-splunk-log-storage/?utm_source=github&utm_medium=readme&utm_campaign=splunk-app&utm_content=blog). How Splunk stores fewer bytes and still returns the original log lines.

## Setup by Splunk Pricing Type

**Ingest pricing.** Splunk's ingest-based subscription is sized by the daily volume of uncompressed data indexed. In Splunk's `license_usage.log`, a compact event counted as its compact text, a template record as its whole text, and the fields the Receiver attaches as no bytes, through the HTTP Event Collector and in relay lines parsed on the indexer as for a Universal Forwarder ([Splunk Licence Terms](tenx-for-splunk/README.md#splunk-licence-terms), [What Splunk Counts](tenx-for-splunk/README.md#what-splunk-counts)). Compact the sources whose count of templates levels off, such as the FortiGate traffic set: 389 templates from its 300,000th event to the last of its 1,120,630. Each measured reduction counts one send of every template record, and each Receiver start sends the templates its events use again, at the cost per start in [Template Records at Each Receiver Start](tenx-for-splunk/README.md#template-records-at-each-receiver-start). [Measured Licence Reduction by Source](tenx-for-splunk/README.md#measured-licence-reduction-by-source) gives the measured sets. A `nullQueue` filter or index route keyed on the event text acts on compact events once it reads a field the profile attaches: see [Index-Time Rules on Compact Events](tenx-for-splunk/README.md#index-time-rules-on-compact-events).

**Activity-based pricing.** Two counters draw down the commitment: an ingest counter for "each GB of uncompressed data indexed", which counts compact events and template records as under ingest pricing above, and a search counter that weights each search by the volume of data it scans. For the search counter:

- On a source with a field profile, indexed under its original sourcetype, searches on the attached fields and its data models run as typed, and on any source `tstats` and counts by index, host or source read the compact events as indexed ([Sources with a Field Profile, Searched as Typed](tenx-for-splunk/README.md#sources-with-a-field-profile-searched-as-typed)). Written through `tx`, a field search reads every compact event in range: in one run on Splunk Cloud Platform 10.8.0.2 that also read the bytes of each job, `EventCode=4670` over 559,673 classic Windows events took 415.1 s through `tx`, 0.7 s typed and 1.3 s on raw ([Events Scanned](tenx-for-splunk/README.md#events-scanned)).
- A keyword search, a search that reads the event text, a field the profile does not attach, and any field or tag search over a source without a profile go through `tx`. The `tx` macro writes three subsearches into a search: `tenxprefilter`, `tenxjobfield plan` and `tenxjobfield words` (`default/macros.conf`). On the trial, `_audit` listed the search and those three subsearch jobs for a field search and a `stats` search through `tx`, and the search and one `tstats` job for a keyword search ([What `tx` Runs](tenx-for-splunk/README.md#what-tx-runs)).
- By their schedules, the app's scheduled searches run 697 times a day: Consume KV and Rebuild Field Replay When New every 5 minutes (288 each), Recompile Compiled Alerts every 15 minutes (96), Rebuild Field Replay every hour (24), and Template Store Integrity daily at 04:23 (1), which reads every template record in `index=tenx_dml` of all time and the template store. Recompile Compiled Alerts also runs after a Consume KV run that stores a new template, and Keep Template Answers ships unscheduled (`default/savedsearches.conf`). Dispatched once each on the trial, a run of Consume KV, Rebuild Field Replay When New, Recompile Compiled Alerts or Keep Template Answers started 1 to 3 jobs that scanned no events, and a run of Rebuild Field Replay started 23 jobs that scanned 8,250,766 events. A Rebuild Field Replay run starts one search for each group of up to 200 senders whose newest events fall within one minute, so its jobs grow with the senders: on Splunk Enterprise 10.6.2.5 with 13,442,424 compact events, a scheduled run that found nothing changed started 288 jobs, 285 of them those searches ([Background Searches](tenx-for-splunk/README.md#background-searches)).
- A click on an Overview row opens a search of that source over the 15 minutes up to its newest event in the page's range. For a source indexed as `tenx_encoded` the search goes through `tx` with no narrowing word and expands every compact event of those 15 minutes; a source indexed under its original sourcetype opens as typed. A compiled alert with no keyword, on a source without a profile, expands every compact event in range on each run: 199,464 events in 72.0 s; on a source with the profile, indexed under its original sourcetype, the alert compiles to the search as typed, 0.7 s as on raw.

[Events Scanned](tenx-for-splunk/README.md#events-scanned) gives the events each measured search scanned, raw and compact, and on the classic Windows and FortiGate sets the bytes each job read, the events' text before compression: `| stats count by EventCode` over 559,673 events read 599,999,157 bytes on raw and 112,621,574 on compact, typed or through `tx`, and `EventCode=4670` read 2,244,064 bytes on raw, 568,576 typed and 112,621,574 through `tx`. Splunk's terms do not say whether GB scanned is measured compressed or uncompressed.

**Workload pricing.** The setup is a budget per service in the Receiver's rate regulator: outside Kubernetes two Fluent Bit filters key it by Splunk sourcetype, and a cap file with no row for a security sourcetype and no `*` row, with `absoluteCap` unset as shipped, or with a cap of 0 on its row, leaves that sourcetype uncapped. On a one-node Splunk Cloud Platform 10.8.0.2 trial, the OpenTelemetry demo's 36 services were sent to the HTTP Event Collector with one service, `kafka`, at 10 times its rate for 150 seconds, in two arms: one with no budget, and one with a budget on `kafka`, the action `offload` and `outputOffload true`, which sends every line in full text with none compact. In the budget arm the 625,323 `kafka` lines over the budget, 31% of the 1,987,368 lines fed, went to a folder standing in for the bucket and were not indexed, and every line of the other 35 services was indexed: Splunk indexed 1,361,863 events and `license_usage.log` counted 302,477,083 bytes, against 1,987,187 events and 431,704,456 bytes with no budget. With no search run, splunkd CPU through the burst averaged 0.426 and 0.431 cores in two runs with no budget, and 0.257 and 0.251 in two runs with it, and over the rest of the feed 0.238 to 0.247 cores in all four runs. The budget keeps the part of a burst above it out of the indexes, and the lower CPU comes from those lines not being indexed ([Budgets by Splunk Sourcetype](tenx-for-splunk/README.md#budgets-by-splunk-sourcetype)). With no source compact, Splunk indexes each event as its original text: there is no compact event to expand, no template record, and no search goes through `tx`. Set budgets on sources that feed no Enterprise Security content, such as application logs, and leave each security sourcetype without a row ([Security Sources](#security-sources)).

**Compact sources under workload pricing.** A budget and compaction are set separately, and a budget needs no compact source. Compact only the sources that have a field profile, indexed under their original sourcetype: searches saved on their attached fields, and their data models, run as typed and expand no event ([Sources with a Field Profile, Searched as Typed](tenx-for-splunk/README.md#sources-with-a-field-profile-searched-as-typed); at 559,673 events, [Measured at 559,673 Events](tenx-for-splunk/README.md#measured-at-559673-events-on-splunk-cloud-platform)). Given the fields the profile attaches, with `--attached-field` or `--attached-fields-file`, the search report gives `runs as typed` to a saved search that has no word, returns no events and reads only those fields, such as a `stats` by `EventCode`, and `needs tx` to a search that returns events ([Which Searches Change When a Source Moves](tenx-for-splunk/README.md#which-searches-change-when-a-source-moves)). On the same node, a fixed mix of 22 searches, typed on the profiled sets with one word through `tx` on three of them, used 18.4 host CPU-s per pass above idle on raw and 14.8 on compact over eight hours; a fit for the drift across the night gives 3.2 CPU-s per pass less on compact, with a 95% interval of 1.5 to 4.9 ([Measured Over Eight Hours](tenx-for-splunk/README.md#measured-over-eight-hours-on-splunk-cloud-platform)). On Splunk Enterprise 10.6.2.5 on one machine with 16 vCPU, the classic Windows and FortiGate traffic sets replayed to 40,327,272 events a side, a mix of 15 searches run one at a time, 13 of them typed and 2 words through `tx`, used 1,000.38 box CPU-s per pass above idle on raw over 12 passes and 589.16 on compact over 16, with every job's events and results equal to raw; on the compact side the typed field, `stats` and data model searches read the attached indexed fields, and on raw Splunk extracts the same fields at search time ([Measured at 40,327,272 Events per Side](tenx-for-splunk/README.md#measured-at-40327272-events-per-side-on-splunk-enterprise)). On the same machine, loading those events through the HTTP Event Collector took 1,738 CPU-s of the splunkd main process, which does the indexing, on raw and 2,343 on compact, 43.1 and 58.1 per million events, and 2,393 and 3,704 box CPU-s with the sender ([Indexing CPU and Index Size](tenx-for-splunk/README.md#indexing-cpu-and-index-size)). Free-text search through `tx` is for occasional use. On the application logs with their profile, a keyword search through `tx` took about 1.6 s per search plus 0.22 ms per compact event read, 20 events returned in 1.65 s against 0.17 s raw and 2,731 events in 2.26 s against 0.21 s ([Free-Text Search Through `tx`](tenx-for-splunk/README.md#free-text-search-through-tx-on-any-source)). On the Windows Security sets, a `tx` saved search that read no event took 2.1 to 2.3 s, and each selected event added 0.25 ms for `stats count by EventCode`, 0.51 ms for the tag search and 0.55 ms for `EventCode=4663` ([Sizing a Search](tenx-for-splunk/README.md#sizing-a-search)). A `tx` search with no narrowing word expands every event in range ([Field and Tag Searches Through `tx`](tenx-for-splunk/README.md#field-and-tag-searches-through-tx-on-a-source-without-a-field-profile)). Index size was measured for the Windows Security XML profile, in hot buckets on the Splunk Cloud Platform trial: 8,311 Windows Security events took 3.863 MB with the shipped profile against 2.684 MB raw in one run and 3.762 MB against 2.508 MB in another, and two arms of 49,866 events 12.879 and 12.723 MB against 7.172 and 6.797 MB. With the profile less five entries that no measured CIM table reads, the 8,311 events took 1.977 MB in the second run, and a search by `ObjectName` on 4663 events takes `tx`. With their profiles, in hot buckets, the classic Windows set took 78.2 MB against 95.4 MB raw, FortiGate traffic 214.1 MB against 137.1 MB, the copied Windows XML set 44.3 MB against 23.6 MB and the application logs 15.0 MB against 26.7 MB. On Splunk Enterprise 10.6.2.5, in warm buckets, the replayed classic Windows set took 1,753.1 MB compact against 2,055.0 MB raw, the replayed FortiGate traffic set 4,376.8 MB against 2,870.9 MB, and the copied Windows XML set 52.7 MB with the shipped profile and 54.7 MB with the wide field list against 26.0 MB raw ([Indexing CPU and Index Size](tenx-for-splunk/README.md#indexing-cpu-and-index-size)). By their schedules, the app's scheduled searches run 697 times a day; a run of Rebuild Field Replay, the hourly one, started 23 jobs that scanned 8,250,766 events on the trial, and 288 jobs on Splunk Enterprise 10.6.2.5 with 13,442,424 compact events, 285 of them searches for the newest events of the senders ([Background Searches](tenx-for-splunk/README.md#background-searches)).

The budget per service is a setting of the Receiver's [rate regulator](https://doc.log10x.com/run/receive/rate/). The regulator ships with no budget, so every line passes to Splunk until an operator sets one. A budget has two parts: a cap for each log pattern per window, and an optional total for each service per window. The operator writes them per service in the regulator's cap and total files. A service is a Kubernetes container. Outside Kubernetes, two Fluent Bit filters make each Splunk sourcetype, index or host a service of its own: see [Budgets by Splunk Sourcetype](tenx-for-splunk/README.md#budgets-by-splunk-sourcetype). Without them, every source on a Receiver outside Kubernetes shares one budget. The regulator's action file sets what happens to a service's lines over its budget. Where it sets no action, those lines pass to Splunk.

For Splunk, the action for the lines over a budget is one of four:

- `compact` keeps every line indexed in Splunk, as compact events this app expands.
- `tier_down` sends the lines in full text by the HTTP Event Collector to a Splunk Cloud Platform Machine Data Lake raw table, in the form Splunk documents for landing events in a raw table.
- `offload` writes the lines in full text to an S3 bucket the customer owns, laid out in the form Splunk documents for a Federated Search for Amazon S3 dataset.
- `drop` leaves the lines out, and they are lost.

[Lines Over a Budget in a Raw Table or a Federated Dataset](tenx-for-splunk/README.md#lines-over-a-budget-in-a-raw-table-or-a-federated-dataset) gives the Fluent Bit blocks for `tier_down` and `offload` and the steps in Splunk. [Security Sources](#security-sources) gives the cap file that leaves a security sourcetype uncapped.

## How It Works

A [compact event](https://doc.log10x.com/run/transform/#compact) carries a template hash and its variable values. The Receiver sends each template once, the app keeps it in its template store, and searches put the constant words back. A word that exists only in a template is not in the index, so a plain keyword search over compact data finds the events where the word is a value and misses the others. To search by what the lines say, write the `tx` macro in front of the search terms, after the index and any metadata or time terms: ``index=app_logs `tx` error "payment failed"``. The words after it are ordinary SPL, applied to the expanded lines. A panel of a classic dashboard saved in this app keeps its SPL unchanged when its search names, in a plain `sourcetype=` or `source=` term, the source type or source its compact events are indexed under: `dashboard.js` routes each panel's search through the app's REST endpoint, which rewrites it to expand them. A panel that reads compact events without naming that source type or source, or whose search the endpoint cannot rewrite, runs no job and shows a message saying what to change. The app's own pages send no panel through it: Overview and Health read the compact form, and the Alerts page runs no panel search. Dashboards in other apps, and Dashboard Studio dashboards, write `tx` in their SPL. An alert created on the app's **Alerts** page compiles once into a native saved search.

### Ingestion Flow

The [Receiver](https://doc.log10x.com/apps/receiver/) running in [Compact mode](https://doc.log10x.com/apps/receiver/compact/) [compacts](https://doc.log10x.com/run/transform/#compact) events at the edge, and Splunk ingests them at reduced size:

```
Receiver  -->  Ingest (HEC)  -->  Template store
                             -->  Index (compact events, metadata as indexed fields)
```

### Search Flow

Each path selects the compact events that can match, then [expands](https://doc.log10x.com/run/transform/#expand) them and applies the search to the original lines:

```
Search bar, Dashboard Studio, saved search:  `tx` macro  -->  prefilter (tenxprefilter)  --\
                                                                                           +-->  Expand  -->  Full results
Classic dashboard panel:  dashboard.js hook  -->  /tenx-search rewrite  -------------------/
```

[Search Cost on Compact Events](tenx-for-splunk/README.md#search-cost-on-compact-events) gives search times and processor time measured on Splunk Cloud Platform against the same events indexed raw, in three groups: sources with a field profile, searched as typed without `tx`; free-text search through `tx`, on any source; and field and tag searches through `tx` on a source without a field profile. The section also says what `tx` runs and what it costs per search and per expanded event.

Scheduled alerts run server-side, where the browser hook never fires. An alert created on the **Alerts** page, or through the `/tenx-alert` endpoint, is **compiled once at save time** into native SPL, a template hash prefilter plus the `tenx-inflate` macro, so the scheduler runs an ordinary saved search. This is handled by the `/tenx-alert` REST endpoint and the **Alerts** page (with a recompile pass that converts `| tx` and `| tenxsearch` alerts and refreshes prefilters as templates appear). See [SAVE_TIME_ALERTS.md](SAVE_TIME_ALERTS.md).

## Receiver-side configuration

Start the Receiver with five arguments in every arrangement that feeds this app; [Step 1 of the
Quickstart](#step-1-choose-where-the-receiver-runs) chooses the arrangement. `receiverOptimize true` makes it send events compact, and `groupJoinLines false` keeps each
forwarder record one Splunk event. The other three are options of the
Receiver's configuration; from engine 1.1.89 they can also follow the app on the command line,
which replaces the values the app's configuration sets. With the published image, beside a Fluent
Bit container:

```
docker run -d --name tenx-receiver --network container:<Fluent Bit container> log10x/edge-10x:1.1.183 \
  @run/input/forwarder/fluentbit @apps/receiver receiverOptimize true varMaxRecurIndexes 0 \
  timestampZone UTC timestampMaxPerObject 1 groupJoinLines false
```

The first argument names the input module for the forwarder in use, here Fluent Bit; the
[forwarder inputs](https://doc.log10x.com/run/input/forwarder/) page lists the others.

The Receiver runs in Fluent Bit's network, so restart the Receiver after each restart of Fluent Bit.
With `Retry_Limit False`, Fluent Bit keeps the records it reads in the meantime and sends them when the
Receiver is back.
Fluent Bit's side, two processes with their buffers on disk, is in the app's README:
[Fluent Bit Beside the Receiver](tenx-for-splunk/README.md#fluent-bit-beside-the-receiver), and
how the Receiver behaves through restarts and a slow destination is in
[Running the Receiver](tenx-for-splunk/README.md#running-the-receiver).

The three options live in two files of the Receiver's config folder (`$TENX_CONFIG`, mounted at
`/etc/tenx/config` in the container image):

```yaml
# pipelines/run/template/config.yaml
var:
  maxRecurIndexes: 0

# pipelines/run/transform/timestamp/config.yaml
timestamp:
  maxPerObject: 1
  zone: UTC
```

With the shipped configuration, these arguments start the Receiver with these values.
Setting them in these files instead works as well.

### Back-references

**Set `varMaxRecurIndexes: 0`.** The app expands templates whose values all travel in the event.
The Receiver's [`varMaxRecurIndexes`](https://doc.log10x.com/run/template/#varmaxrecurindexes)
setting lets a template refer back to an earlier value (`$N`) instead. The setting applies to the
whole Receiver process. At 0, modeled reduction is about half a percentage point lower on a
Kubernetes/OTel dataset, and every event expands exactly.

A Receiver that also feeds Elasticsearch applies the setting there too. The
[elasticsearch-plugin](https://github.com/log-10x/elasticsearch-plugin) decodes either form, and
that traffic compresses about half a point less.

### Timestamps

**Set `timestampZone: UTC`.**

A timestamp that carries no zone marker of its own, `2025-10-02 06:35:34,498`,
is only a time once something decides which zone it was written in. The Receiver
decides, and by default it uses the clock of the host it runs on. That choice is
not recorded in the compact event, so this app cannot recover it: the same line
compacted on a host in New York and on a host in UTC produces two different
events, and nothing downstream can tell them apart.

Pinning the Receiver to UTC makes that choice fixed and knowable, and this app's
`tenx-inflate` macro renders in UTC to match. Without it, expansion returns a time
shifted by the difference between the Receiver's host clock and UTC.

A timestamp written in UTC, ending in `Z`, `+0000` or `+00:00`, is unaffected.

### One timestamp per event

**Set `maxPerObject: 1`** in the Receiver's timestamp configuration (`timestamp.maxPerObject`).

The Receiver records every timestamp it finds in an event as its own slot. This app stores one
timestamp format per template, so a template with two slots cannot render both. At `1` the first
timestamp keeps its slot and any later one becomes an ordinary variable whose text round-trips
unchanged.

### Store-time checks

Back-references and multi-timestamp templates are detected when stored. Their events stay compact
and carry `tenx_expand_refused` naming the reason, `back-reference` or `multiple-timestamps`, so
every expanded line is the line the Receiver read. Through Fluent Bit, that line has LF line ends
where the file had CR LF
([What Splunk Indexes for a Compact Event](tenx-for-splunk/README.md#what-splunk-indexes-for-a-compact-event)).
In the relay-line check, `tx` returned each event's raw text less its line ends, time and host
([Universal Forwarder Relay Lines](tenx-for-splunk/README.md#universal-forwarder-relay-lines)).
On expanded events, `linecount` and `punct` differ from the raw event's. The Health page lists
every refused template. A template is stored only when its text gives its template hash, and the
first text stored under a hash stays;
[Template Store Integrity](tenx-for-splunk/README.md#template-store-integrity) describes the
checks. A Receiver's clock zone leaves no trace in the data, so
`timestampZone: UTC` is required rather than checked.

An event whose template is found but whose expansion gives no text also stays compact, with
`tenx_expand_refused` set to `empty-expansion`; an event whose template is not found, with
`no-template`. An empty line has an empty template, and `tx` returns its event with empty text.

### Event time on compact events

A compact event's `_time` is the time in its original log line wherever the Receiver wrote
one, and the time Splunk indexed it otherwise. The Receiver writes a template's timestamp as
an epoch in the event's first variable, 13 digits for milliseconds or 19 for nanoseconds.
The `tenx-event-time` transform sets `_time` from the event's first variable of that shape
while the event is parsed, when that time falls between 2,000 days before indexing and 2 days
after. The window is fixed in the transform; `MAX_DAYS_AGO` and `MAX_DAYS_HENCE` do not change
it. An event outside it, such as a replay of logs more than 2,000 days old, takes the time
Splunk indexed it. Searches and alerts over a time range select late and replayed logs by
the time in the line.

Measured on Splunk 9.4.15, 10.4.3 and 10.6.0.5, the same on each, with the OpenTelemetry demo
sample, 157,228 compact events: of the
134,668 whose original line carries a timestamp Splunk recognizes, 134,340 get that time as
`_time` to the second and 133,658 to the millisecond. The other 328 are lines without a full
date, which the Receiver and Splunk complete differently (glog lines carry no year, and three
lines carry only a time of day), and three lines where Splunk reads a number as a time. Where
a template's timestamp stops at whole seconds, `_time` does too.

The transform adds no bytes to the licence count: in the licence run published in
[log-10x/benchmarks](https://github.com/log-10x/benchmarks/tree/main/splunk-license) (`splunk-license/`), on Splunk 10.4.3,
`license_usage.log` counted exactly the raw text of the compact events, 74,338,244 bytes, with it on. The transform is a
parsing setting, so it runs where compact events are parsed (see Step 2).

### Timestamps in expanded lines

Every timestamp renders in UTC for every viewer, at every hour of the year. Checked on Splunk
9.4.15, 10.4.3 and 10.6.0.5 with 10,708 events at 2,677 instants, among them every ten minutes for 14 hours either
side of the 2026 daylight-saving transitions, expanded by viewers in eight zones (UTC,
America/New_York, Europe/London, Australia/Sydney, Pacific/Chatham, America/Adak,
Asia/Kolkata, Etc/GMT-4): every line is the UTC text. A zone in the timestamp format prints
`+0000` or `UTC`.

## Quickstart

### Prerequisites

| Requirement | Description |
|-------------|-------------|
| Splunk platform | Splunk Enterprise 9.4 through 10.6, or Splunk Cloud Platform (checked on 10.7 and 10.8) |
| Admin Access | Required for app installation and KV Store setup |

### Step 1: Choose Where the Receiver Runs

One question decides it: do the source's raw events depend on a heavy forwarder's index-time masks
(`SEDCMD`, `_raw` rewrites), `nullQueue` filters or index routing?

- **Yes:** the Receiver runs beside the heavy forwarder. The heavy forwarder applies those rules to
  the raw events and hands the result to the Receiver, so the compact events carry the masked text
  and filtered events never reach it, and no HEC token is needed. Steps:
  [Receiver Beside a Heavy Forwarder](tenx-for-splunk/README.md#receiver-beside-a-heavy-forwarder).
- **No:** the Receiver runs beside Fluent Bit or Fluentd, which sends to the HTTP Event Collector
  ([Fluent Bit Beside the Receiver](tenx-for-splunk/README.md#fluent-bit-beside-the-receiver)), or
  writes files a Universal Forwarder reads
  ([Universal Forwarder Relay Lines](tenx-for-splunk/README.md#universal-forwarder-relay-lines)).
  There the Receiver reads each event as the host wrote it, and index-time rules apply to raw events
  only. A filter, index route or host rule that reads a field the profile attaches acts on compact
  events when written as `INGEST_EVAL` on the sourcetype they arrive under; a mask does not (see
  [Index-Time Rules on Compact Events](tenx-for-splunk/README.md#index-time-rules-on-compact-events)).

The Receiver attaches fields from the text of the event it receives (the field profile's readers,
such as `xml` for Windows Security XML). Beside a heavy forwarder that is the text after its masks;
on the other two arrangements it is the text as the host wrote it, so an attached indexed field
carries the value as written. [Where the Receiver Runs](tenx-for-splunk/README.md#where-the-receiver-runs)
compares the three. Security sources also take the steps of
[Compact Events Under the Original Sourcetype](tenx-for-splunk/README.md#compact-events-under-the-original-sourcetype),
so that their data models read them. The data models were checked against raw for Windows Security,
in XML and as classic text, and FortiGate.

### Step 2: Install Splunk App

Download the package from Splunkbase, install it with Splunk's app install, and restart:

```bash
$SPLUNK_HOME/bin/splunk install app tenx-for-splunk-<version>.tar.gz
$SPLUNK_HOME/bin/splunk restart
```

In a shell without a Splunk login, add `-auth <user>:<password>` to the install.

In a distributed deployment, install the app on the search heads and on the indexers or heavy
forwarders that parse compact events; beside a heavy forwarder, that heavy forwarder parses them.
The compact sourcetype's parsing settings, `TRUNCATE` and the event time, apply on the instance
that parses the data. [What to Install on Each Tier](tenx-for-splunk/README.md#what-to-install-on-each-tier) lists every tier.

### Step 3: Create the Index, and the HEC Token on the HEC Route

Create an index named `tenx_dml` for templates. On the HTTP Event Collector route, create one HTTP
Event Collector token whose allowed indexes include `tenx_dml` and the compact index. The forwarder
sets the index and source type of each event it sends with that token:

| Events | Index | Source type |
|--------|-------|-------------|
| Template records | `tenx_dml` | `tenx_dml_raw_json` |
| Compact events | Your compact index | `tenx_encoded` |

### Step 4: Configure the Receiver and Forwarder

Start the Receiver with `receiverOptimize true`, `varMaxRecurIndexes 0`, `timestampZone UTC`, `timestampMaxPerObject 1` and `groupJoinLines false` (see [Receiver-side configuration](#receiver-side-configuration)), and set up the forwarder as the section of the chosen arrangement shows. On the HTTP Event Collector route, the forwarder sends with the token: templates to `tenx_dml`, and each compact event as the message with the record's metadata as indexed fields. The [setup guide](https://doc.log10x.com/apps/receiver/compact/splunk/) has the Fluent Bit and Fluentd configuration.

### Step 5: Point the App at Your Compact Index

Set the `tenx-events` macro to the compact index under **Settings > Advanced search > Search macros**, for example `index=my_compact_index (sourcetype::tenx_encoded OR tenx_sourcetype::*)`. Every `tx` search, the Overview and Health pages and the field replay searches start from this macro, so it decides which indexes they read. Write each sourcetype in the indexed form `sourcetype::`, as in the example. The shipped definition names no index, so until it names the compact index they read the indexes each role searches by default.

Where an index also stores raw events of the same sources, such as those indexed before the Receiver, name them in the `tenx-raw-events` macro so that `tx` returns them too: see [Raw Events from Before the Receiver](tenx-for-splunk/README.md#raw-events-from-before-the-receiver).

### Step 6: Load Existing Templates

The **Consume KV** saved search stores new templates every five minutes, and its first run after an install or an upgrade reads every template record in the index. To load them again after the KV collection was emptied or restored, run this once as a user with the admin or sc_admin role:

```spl
| makeresults | sendalert tenx_dml_to_kv param.from=0
```

The app's **Backfill KV** saved search carries the same search; the **Run** button does not fire its alert action, so run the search above. See [Loading Templates Indexed Earlier](tenx-for-splunk/README.md#loading-templates-indexed-earlier).

As shipped, every role can read the stored template text, the constant text of the log lines of every compact index. To keep it to the roles that search every compact index, follow [Who Reads the Templates](tenx-for-splunk/README.md#who-reads-the-templates).

### Step 7: Verify End-to-End

Run these SPL queries to confirm everything is working:

**Check templates are arriving:**
```spl
index=tenx_dml sourcetype=tenx_dml_raw_json | head 10
```

**Check that templates are stored:**
```spl
| inputlookup tenx-dml-lookup | stats count
```

**Check compact events expand:**
```spl
index=your_logs_index `tx` | head 10
```

### Step 8: Compile Scheduled Searches

A scheduled saved search of another app, such as a detection, runs its search as written. To compile every scheduled search that can read compact events, in the app it lives in, with no step for each search, schedule the **Compile Scheduled Searches** saved search of the Log10x App: **Settings > Searches, reports, and alerts**, then **Edit Schedule** on that search. It ships unscheduled. The run skips the saved searches of the apps that ship with Splunk, and a search that names only indexes or sourcetypes without compact events, such as `index=_internal`. Its results list each search and what the run did with it, and Health lists the searches it leaves for a person. `| tenxcompile restore=all` puts every search it compiled back as written. A compiled search is the local copy of that saved search in its app. When an update of that app changes the search it ships in its `default/savedsearches.conf`, the next run of **Recompile Compiled Alerts** compiles the new search by the same rules, and a restore puts back the new search; a compiled search a person edited keeps the person's text. A search a restore put back as its app ships it takes a later search of the app as written. The pass reads the app's search from the search head's copy of its `default/savedsearches.conf`; on a one-node Splunk Enterprise 10.6.2.5 the `splunk` user read that file and its search matched the saved search's text. See [Compiling Every Scheduled Search](SAVE_TIME_ALERTS.md#compiling-every-scheduled-search).

## Security Sources

In compact mode the Receiver sends every event of a source to Splunk, and Splunk indexes all of them: the compact events and the events the Receiver sends as their own text.

**Detections.** A security source can be compact. With a field list that names them, the Receiver attaches the fields its detections read, Splunk indexes the compact events under the original sourcetype, and a detection that reads only attached fields can run as typed. The `/tenx-alert` endpoint compiles one detection for compact events, and, once scheduled, the **Compile Scheduled Searches** saved search compiles every scheduled search in the app it lives in ([Step 8](#step-8-compile-scheduled-searches)). On a Splunk Cloud Platform 10.8.0.2 trial with app 1.3.9, 87 Windows Security detections of Splunk's security_content ran over 382 Windows Security XML events of Splunk's attack_data samples, each first as typed on the compact events, and each whose rows differed from the raw index's then compiled by the endpoint. With the wide field list in [`profiles/windows-security-xml-wide.yaml`](profiles/windows-security-xml-wide.yaml) and each event posted to Fluent Bit's `http` input, 85 of 87 returned the raw index's rows as typed and 1 more compiled. With the shipped field list and the events read from a file by Fluent Bit's `tail` input, 24 did as typed and 52 more compiled, and 10 of the other 11 differ only by the carriage returns that the `tail` input removed. The one other difference in each run is a search ending in `transaction`, whose compiled search returns the same 3 rows with fields the raw rows do not carry. The pass of **Compile Scheduled Searches** decides from the compile alone, before any search runs: it writes each search whose compile is NATIVE, here the 72 detections whose leading search reads the `wineventlog_security` macro, 70 of which had returned the raw index's rows as typed with the wide list, and leaves as typed the 15 `tstats` detections, which the compile passes through (`bin/tenx_compile_pass.py`). With app 1.3.10 on the same stack and events, after one run of the pass over the 87 saved as scheduled searches, 86 of 87 returned the raw index's rows with the wide list and 76 of 87 with the shipped list, and `| tenxcompile restore=all` put back all 72 searches the pass compiled ([Detections Compiled in One Pass](tenx-for-splunk/README.md#detections-compiled-in-one-pass)). With app 1.3.12 and the wide list, the shipped **Compile Scheduled Searches** saved search, dispatched once, ran as `splunk-system-user` over the 87 detections saved as shared searches in the `search` app and in `Splunk_SA_CIM`, with their macros shared with every app: 86 of 87 returned the raw index's rows, the pass wrote the 72 it compiled to the shared saved searches themselves and skipped the 25 saved searches of the apps that ship with Splunk, and the restore put back 72 of 72. [Detections on Compact Events](tenx-for-splunk/README.md#detections-on-compact-events) gives the method and each difference, and step 1 of [Compact Events Under the Original Sourcetype](tenx-for-splunk/README.md#compact-events-under-the-original-sourcetype) the Receiver's launch line with the wide list.

**Bursts.** A burst of security events, such as a brute-force run or a scan, reaches Splunk whole unless an operator has set a budget that covers its source. The Receiver's [rate regulator](https://doc.log10x.com/run/receive/rate/) ships with no cap, no total and the action `pass`. Budgets are set per service in the regulator's cap, total and action files. A service without a cap row of its own takes the cap file's `*` row, and without a `*` row the fleet-wide `absoluteCap`, which is unset by default (`absoluteCap` in the regulator's configuration file, `rateReceiverAbsoluteCap` as a Receiver launch option). A cap of 0 exempts a service from every cap, the `*` row and `absoluteCap` included. A service without an action row takes the action file's `*` row, and without one the action `pass`, under which its lines over a budget reach Splunk too.

A security source stays uncapped by configuration. Outside Kubernetes, key the budgets by sourcetype, as [Budgets by Splunk Sourcetype](tenx-for-splunk/README.md#budgets-by-splunk-sourcetype) shows; without that key every source on a Receiver shares one budget, and a `*` row caps the security source with the rest. A security sourcetype is never capped when the cap file has no row for it, no `*` row and `absoluteCap` unset, or when its row has a cap of 0, which applies under a `*` row too. With no row for it, all 4,200 lines of a burst of Windows Security events at 10 times their rate reached the Receiver's Splunk output, in a check where files stood in for Splunk; the runs are in that section.

Where a budget does cover a source, its action decides where the lines over the budget go:

- `compact`: Splunk indexes them as compact events, like the rest of the source.
- `tier_down`: Fluent Bit sends them in full text to a Machine Data Lake raw table, and Splunk does not index them.
- `offload`: Fluent Bit writes them in full text to the customer's S3 bucket for Federated Search for Amazon S3, and Splunk does not index them.
- `drop`: the lines are lost.

Correlation searches, risk rules and data models read only what Splunk has indexed in an index. Lines in a raw table or a federated dataset are in no index, and dropped lines are gone, so a source that feeds Enterprise Security takes no budget, or the action `compact`. This app reports nothing about budgets: no page or saved search of the app lists a sourcetype whose lines a budget capped, sent to storage or dropped.

Splunk's pages for these two features say how each store is searched:

- A raw table is searched from the Catalog, filtered by `source`, `sourcetype`, `host` and time, and "Raw tables are storage-optimized, not search-optimized".
- Lines in a raw table can be promoted from the Catalog into a new Splunk index: "You cannot promote data into an existing Splunk index".
- A federated dataset on Amazon S3 is searched in SPL2: "You cannot use SPL to search federated datasets that you create in Catalog".
- A federated search scans at most 10 TB and returns at most 10 million events.

**Index-time masks, filters and index routing.** Sources whose raw events depend on a heavy forwarder's `SEDCMD` masks, `nullQueue` filters or index routing take the Receiver beside the heavy forwarder. There the heavy forwarder applies those rules to the raw events before compaction: see [Where the Receiver Runs](tenx-for-splunk/README.md#where-the-receiver-runs). On one host with an IPv4 mask, a filter and an index route on the heavy forwarder, 1,900 of 1,900 Windows Security XML events and 850 of 850 application lines expanded to the raw arm's text, in the same index, with no unmasked address in any compact event, attached field or template record ([Receiver Beside a Heavy Forwarder](tenx-for-splunk/README.md#receiver-beside-a-heavy-forwarder)). On compact events indexed under their original sourcetype, that sourcetype's index-time rules acted on none of the 202 events measured. A filter, index route or host rule that reads a field the profile attaches acts on compact events when written as `INGEST_EVAL` on the sourcetype they arrive under; a mask goes before the Receiver: see [Index-Time Rules on Compact Events](tenx-for-splunk/README.md#index-time-rules-on-compact-events).

**Data models.** For security sources, index compact events under their original sourcetype, with the fields the Receiver attaches: one field profile on the Receiver, and one `props.conf` line where the events are parsed, on Splunk Enterprise or Splunk Cloud Platform. [Compact Events Under the Original Sourcetype](tenx-for-splunk/README.md#compact-events-under-the-original-sourcetype) gives the steps, and [Search Cost on Compact Events](tenx-for-splunk/README.md#search-cost-on-compact-events) lists the searches that read events indexed this way without `tx`, among them the CIM data models of Windows Security and FortiGate. The `tx` macro returns the original text, with the fields, event types and tags of the original sourcetype. Under this setup a search on the attached fields and a data-model search return what raw returns, and a keyword typed without `tx` returns only the events where the word is a value, under the raw sourcetype's name and with no message; free-text search on these sources goes through `tx`. The [search report](tenx-for-splunk/README.md#which-searches-change-when-a-source-moves) gives `needs tx` to each saved search, alert and dashboard panel whose search terms contain a word; a search typed in the search bar runs as written.

- Sources, routes and measured results: [Sources and Routes](tenx-for-splunk/README.md#sources-and-routes)
- Index-time masks, filters and routing: [Where the Receiver Runs](tenx-for-splunk/README.md#where-the-receiver-runs), [Index-Time Rules on Compact Events](tenx-for-splunk/README.md#index-time-rules-on-compact-events)
- Event time per source: [Event Time by Source](tenx-for-splunk/README.md#event-time-by-source)
- Setup: [Fields of the Original Sourcetype](tenx-for-splunk/README.md#fields-of-the-original-sourcetype), [What to Install on Each Tier](tenx-for-splunk/README.md#what-to-install-on-each-tier)

Before a source moves, [the search report](tenx-for-splunk/README.md#which-searches-change-when-a-source-moves) lists which of a search head's saved searches, alerts and dashboard panels need an edit.

## Pages

| Page | What it shows |
|------|---------------|
| **Overview** | Compact events for the chosen time range, and the event text volume they save and the reduction with the template records indexed in the range (`tenx_dml`) counted against the saving, as the licence figures at the top of this README count them; per index and source type, the reduction of the event text alone. A row opens a search of that source over the 15 minutes up to its newest event in the range: through `tx` for a source indexed as `tenx_encoded`, and as typed for a source indexed under its original sourcetype, which returns its events in compact form until `tx` is written in the search. Event text sizes are counted in characters, estimated from a sample of the compact events; template record sizes are read from every record in the range, and event counts are exact. On the 8,311 Windows Security events in XML the event text alone is 81.5% smaller, and with the template records counted 59.2% smaller. |
| **Health** | Seven checks: compact events and template records arriving, templates stored and not yet stored, templates the app refuses to expand, the latest 2,000 compact events in range expanded with none left in compact form, and the template store against the template index. Five events are shown as indexed beside the text a search returns, with the template store's last load. When there are any, the page lists templates the app refuses to expand, template records the app did not store, and source types with index-time masks in the search head's props, which act on raw events only (see [Index-Time Rules on Compact Events](tenx-for-splunk/README.md#index-time-rules-on-compact-events)). |
| **Search** | Splunk's search page; write `tx` in front of the search terms. |
| **Alerts** | Compile a search and a name into a saved search that runs as native SPL. Its schedule, time range and actions are set on the saved search afterwards, or sent with the search to the `/tenx-alert` endpoint (see [SAVE_TIME_ALERTS.md](SAVE_TIME_ALERTS.md)). |

## Components

| Component | Description |
|-----------|-------------|
| **Search Hook** | `dashboard.js`, routing each classic dashboard panel's search to the Search Handler |
| **Search Handler** | `/tenx-search` REST endpoint rewriting a search for compact events |
| **tx Macro** | Written in front of a search to search compact events by what the lines say, with the search-time fields of the original sourcetype, from the search bar, Dashboard Studio, saved searches and alerts; see [Fields of the Original Sourcetype](tenx-for-splunk/README.md#fields-of-the-original-sourcetype) |
| **tenxreplay Command** | Writes the replay macros `tx` runs, from the search head's props; run by the Rebuild Field Replay saved searches |
| **Search Report** | `bin/tenx_search_report.py`: says which saved searches, alerts and dashboard panels run unchanged or need `tx` when a source moves to compact events; see [Which Searches Change](tenx-for-splunk/README.md#which-searches-change-when-a-source-moves) |
| **tenxprefilter Command** | Run once per search by the `tx` macro; reads the search, looks up the templates that carry its words, and selects the compact events to expand |
| **tx and tenxsearch Commands** | `\| tx <search>` and `\| tenxsearch searchstring="..."`: generating commands that write every event out through Python, kept so saved searches written with them keep working |
| **tenxrecompile Command** | Recompiles every compiled alert so it picks up new templates |
| **tenxcompile Command** | Compiles the scheduled saved searches of every app for compact events, in the app each lives in, and puts them back with `restore` |
| **Alert Compiler** | `/tenx-alert` REST endpoint compiling a search into a native scheduled alert at save time (with a recompile/migrate pass) |
| **Alerts Page** | Compiles, reviews and recompiles save-time alerts |
| **Template Store** | The templates searches use to expand events, in the `tenx_dml` KV store collection |
| **tenx-inflate Macro** | Expands each compact event with its template |
| **Consume KV Search** | Scheduled search storing new templates in the template store, each only when its text gives its template hash |
| **Backfill KV Search** | The same template load from the start of the index, after the template store was emptied or restored |
| **Keep Template Answers Search** | Runs `tenxdictwarm` every 15 minutes once it is scheduled, keeping the `tx` prefilter's template answers for the words any role searched; the `tx` searches of admin and sc_admin use the kept answers, and a search by another role reads every template record; ships unscheduled |
| **Template Store Integrity and Template Store Writes** | The template text of each stored template against the template records in the index, an alert run daily; and the writes to the store, a report run by hand |
| **Recompile Compiled Alerts Search** | Runs `tenxrecompile` every 15 minutes, and after a Consume KV run that stores a new template |
| **Compile Scheduled Searches Search** | Runs `tenxcompile` every 15 minutes once it is scheduled; ships unscheduled |
| **Rebuild Field Replay Searches** | Run `tenxreplay` every hour, and every five minutes for sourcetypes not yet covered |
| **Overview Page** | Compact events, volume saved and reduction per source |
| **Health Page** | Checks that events arrive, templates are stored and the latest 2,000 compact events expand |

## Estimate the Saving on Existing Splunk Data

To find optimization opportunities in your existing Splunk data, point the [Log10x MCP server](https://doc.log10x.com/apps/mcp/) at your Splunk backend with read-only credentials and ask it to run a cost POC. The server pulls a representative sample via SPL, runs the 10x engine locally to rank message types, and returns a per-pattern cost and savings report with drop/compact/offload actions. Install with `claude mcp add --transport stdio --env LOG10X_API_KEY=your-api-key log10x -- npx -y log10x-mcp`.

## Documentation

For complete documentation including troubleshooting, advanced configuration, and integration guides, see:

- [Log10x App documentation](https://doc.log10x.com/apps/receiver/compact/splunk/)
- [Save-time alert compilation](SAVE_TIME_ALERTS.md): how scheduled alerts on compact data are compiled and kept current
- [Receiver Documentation](https://doc.log10x.com/apps/receiver/)
- [Log10x Documentation](https://doc.log10x.com/)

## License

This repository is licensed under the [MIT License](LICENSE).

### Log10x Receiver license

This repository contains a Splunk app for expanding Log10x compact events. The app is open source. The Log10x Receiver that produces compact events is priced per node, at the same price for any volume, and runs on the built-in Free tier with no license token on up to 10 nodes, with no expiry. Prices and how nodes are counted are on [log10x.com/pricing](https://www.log10x.com/pricing?utm_source=github&utm_medium=readme&utm_campaign=splunk-app&utm_content=license).

| Component | License |
|-----------|---------|
| This repository (Splunk app) | MIT (open source) |
| Log10x Receiver | Free tier on up to 10 nodes; priced per node above 10 |

**What this means:**
- This Splunk app may be used, modified and distributed freely under the MIT License
- The Log10x Receiver runs with no license token on up to 10 nodes
- Above 10 nodes, the Receiver is priced per node, at the same price for any volume
- Compact events stay readable with this app alone, which makes no outbound calls: see [Keeping History Readable](tenx-for-splunk/README.md#keeping-history-readable)

**Get Started:**
- [Log10x Pricing](https://www.log10x.com/pricing?utm_source=github&utm_medium=readme&utm_campaign=splunk-app&utm_content=footer)
- [Documentation](https://doc.log10x.com)
- [Contact Sales](mailto:sales@log10x.com)

## Contributing

Contributions are welcome as pull requests to this repository.

## Support

For issues and feature requests:
- Open an issue on [GitHub](https://github.com/log-10x/splunk-app/issues)
- Contact the Log10x team at [support@log10x.com](mailto:support@log10x.com)
