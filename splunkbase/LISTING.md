# Splunkbase listing: Log10x App

This file is the source of the Splunkbase listing: each section below is one part of the
Splunkbase submission form, in the order the form asks for it, and each quoted block is the text
of one form field, pasted as written. The package is built from `tenx-for-splunk/` with the
command under [For the submitter](#for-the-submitter).

## Basic information

| Field | Value |
|---|---|
| App name | Log10x App |
| Author | Log10x |
| Hosting | Splunkbase will host my app |
| Access level | Anyone can download the app |
| Content type | App |

The app name must match `[ui] label` in `default/app.conf` exactly.

## Legal information

| Field | Value |
|---|---|
| End-user license | Other: MIT License, https://github.com/log-10x/splunk-app/blob/main/LICENSE |
| Export control | The package contains no encrypted code |

## App description

**Summary**

> The Log10x App searches, charts and alerts on compact events in Splunk. The 10x Receiver compacts each event before Splunk indexes it, and the app expands it back to its original line at search time, so every event stays indexed and searchable. Under ingest pricing, Splunk meters the uncompressed data indexed, and its license_usage.log counted a compact event as its compact text, a template record as its whole text and an attached field as no bytes; the measured reductions hold for sources whose count of templates levels off, with one send of each template record, and each Receiver start sends the templates its events use again; under activity-based pricing, the ingest counter counts compact events and template records as under ingest pricing, and the search counter weights each search by the data it scans: on a profiled source, searches on the attached fields and the data models run as typed, free-text search goes through tx, which runs as four search jobs, and the app's scheduled searches run 792 times a day; under workload pricing, the setup is a budget per service in the Receiver's rate regulator (https://doc.log10x.com/run/receive/rate/): on a Splunk Cloud Platform trial, with a budget on one of 36 services during its burst at 10 times its rate, Splunk indexed 1,361,863 events and counted 302,477,083 licence bytes, against 1,987,187 events and 431,704,456 bytes with no budget, and every line of the other 35 services was indexed; the sources compacted are those with the Receiver's field profile, indexed under their original sourcetype, whose detections, field searches on the attached fields and CIM data models (Windows Security and FortiGate) run as typed with no expansion, as the Search cost note below lists; tstats and counts by index, host or source read any compact event with no expansion. For Splunk, the action for the lines over a budget can be compact, which keeps them in Splunk, or offload, which writes them to an S3 bucket the customer owns, from which the Retriever fetches matching events back to Splunk on demand (https://doc.log10x.com/faq/stacks/splunk/optimization/). With Receiver 1.1.183 and the template records counted, Splunk's license_usage.log on Splunk Cloud Platform 10.8.0.2 counted 81.0% less for 559,673 Windows Security events as classic text and 56.6% less for 1,120,630 FortiGate traffic events, against the same events indexed raw (each set's bytes and how they were counted: https://github.com/log-10x/splunk-app/tree/main/tenx-for-splunk#measured-licence-reduction-by-source). Checked line by line against the same events indexed raw: through tx, every Windows Security XML and FortiGate event returns the text the Receiver received, with its time, host and source (read through Fluent Bit, a CR LF line end comes back as LF), and 5,000 of 5,000 application log lines return byte-identical through the HTTP Event Collector and a file input. Under ingest pricing, the same license then takes in more: sources that were sampled, filtered or kept out of Splunk to stay under the limit can come back, or the license can be smaller.
>
> To search by what the lines say, write the tx macro in front of an ordinary search: index=my_index `tx` "payment failed" NOT retry. The macro runs as native SPL in the search bar, Dashboard Studio, saved searches and alerts, and NOT, OR, groups, phrases, field conditions, and values such as IP addresses and hostnames behave as they do on the original data. A wildcard inside a word, TERM() and NOT CASE() can return more or fewer events than on the original data in the cases the README lists (https://github.com/log-10x/splunk-app/tree/main/tenx-for-splunk#words-under-not). Classic dashboards of this app keep their SPL: the browser sends each panel's search to the app, which rewrites it on the server. An alert created on the app's Alerts page is compiled once into a native saved search.
>
> The 10x Receiver produces compact events. The Receiver is priced per node, at the same price for any volume, and is free on up to 10 nodes; prices and how nodes are counted are at https://www.log10x.com/pricing. No sign-up is required: with no license token the Receiver runs the full product on up to 10 nodes, air-gapped, with no expiry (https://doc.log10x.com/manage/license/). The app itself is open source under the MIT license.

**Short description**

> Compact events cut the bytes Splunk counts against the license or as ingest, and expand back
> to their original lines at search time, with every event indexed. One macro in front of a
> search covers the search bar, Dashboard Studio, saved searches and alerts, and the CIM data
> models read compact Windows Security and FortiGate events indexed under their original
> sourcetype.

**Details**

> **Two ways to search compact events**
>
> - Classic dashboards saved in this app, other than its Overview and Health, which read the compact
>   form: `dashboard.js` routes each panel's search through the app's REST endpoint, which rewrites it. Panels keep their SPL. Panels in other apps put the `tx`
>   macro in their SPL, as Dashboard Studio panels do.
> - Everywhere else: write the `tx` macro in front of the search terms, after the index and any
>   time terms, as in ``index=my_index earliest=-4h `tx` "payment failed" NOT retry``. The words
>   after `tx` are the search, written as it would be on the original data.
>
> **Pages**
>
> Overview shows, per index and sourcetype, the compact events in the chosen time range and
> how much event text volume they save; its reduction leaves out the template records, which the
> licence figures in the summary count. Clicking a row opens a `tx` search of that index and
> sourcetype. Health checks that compact events and their template records arrive, that the
> templates are stored as indexed, and that the latest 2,000 compact events in range expand.
>
> The Search page is Splunk's search bar, and the Alerts page saves a search on the original
> text as a native saved search. Overview and Health find compact events through the
> `tenx-events` macro, set in installation step 5.
>
> **Security sources**
>
> In compact mode the Receiver sends every event of a source to Splunk, and Splunk indexes all
> of them. The Receiver's rate regulator (https://doc.log10x.com/run/receive/rate/) ships with no
> budget, so a burst, such as a brute-force run or a scan, reaches Splunk whole unless an operator
> sets one. A security source stays uncapped by configuration: outside Kubernetes, two Fluent Bit filters key the
> budgets by sourcetype, and a security sourcetype with no cap row and no `*` row, with the
> Receiver's `rateReceiverAbsoluteCap` unset as shipped, or with a cap of 0, passed every line of a burst at 10 times its rate. Where a budget covers a source, the
> action `compact` keeps every line indexed; `offload` sends the lines over the budget to an S3 bucket the customer
> owns, where correlation searches, risk rules and data models read them only after the Retriever
> loads them back into Splunk as new data. Sources with index-time masks, filters or index routing
> run the Receiver beside a heavy forwarder, where those rules apply before compaction. In the other
> arrangements, a filter or index route that reads a field the Receiver attaches acts on compact
> events when written as `INGEST_EVAL`, and a mask does not.
>
> **Data models**
>
> As shipped, compact events are indexed as `tenx_encoded`, which the CIM data models do not read.
> For a security source, the Receiver, at release 1.1.183, takes the source's field profile and
> attaches the fields that the CIM models read, and an operator adds one `props.conf` line where
> events are parsed, `TRANSFORMS-tenx_type = tenx-original-sourcetype` on `tenx_encoded`, which
> indexes each compact event under its original sourcetype. The app ships the transform and does not
> set the line. On Splunk Cloud Platform the line is set through the REST API as sc_admin. Searches on those models, accelerated
> or not and through `tstats`, then return what the same events return indexed raw:
>
> - Windows Security in XML: Authentication, Change; Endpoint Processes field by field through
>   `tstats` on Splunk Cloud Platform 10.8.0.2
> - Windows Security as classic text: Authentication, Change, Endpoint Processes
> - FortiGate: Network_Traffic
> - AWS CloudTrail: searched through `tx`, with the AWS add-on's search-time fields
>
> A keyword typed without `tx` on these sources returns only the events where the word is a value,
> under the raw sourcetype's name and with no message, so free-text search on them goes through
> `tx`. Searches that read the event text, such as a notable event's drilldown, take `tx`; the Search
> cost note below lists the searches that run without it.
>
> **Search coverage**
>
> - Outside a classic dashboard, a keyword search without `tx` returns only the events where
>   the word is a value, and a search with no keywords returns compact `~hash,...` rows.
> - `tx` stops a search with a message when `earliest=` or `latest=` comes after it, or when a
>   comma after it is outside quotes: Splunk would match the first against no event and the
>   second literally.
> - Classic dashboards and the `| tx` command rewrite the search, and refuse it with a message, with
>   no job run, when it reads compact events and cannot be rewritten, such as a sourcetype inside an
>   OR with other terms, `sourcetype=x OR host=y`; when it names no compact sourcetype and a
>   `tstats` count finds compact events in the indexes it reads; when it names the original
>   sourcetype of compact events; when its template lookup did not finish; and when it cannot be
>   parsed, such as a quoted phrase that contains an escaped quote, compact events or not.
> - Dashboard Studio loads no app JavaScript; its panels use the `tx` macro, which passes
>   Splunk's risky-command check.
> - A compact event's `_time` is the time in its original line where the template has a
>   timestamp, and its index time where it has none. The setting applies where events are
>   parsed, so the app is installed on indexers or heavy forwarders as well as search heads.
>
> **Fields of the original sourcetype**
>
> - `tx` gives each expanded event the search-time fields of its original sourcetype: the
>   add-on's extractions, aliases, lookups, event types and tags.
> - Tested on Windows Security, AWS CloudTrail and FortiGate events with their add-ons, against
>   the same events indexed raw.
> - The search report, `bin/tenx_search_report.py`, lists which saved searches, alerts and
>   dashboard panels of a search head run unchanged after a source moves to compact events, and
>   which need `tx`.
>
> **Search cost**, by source setup (Splunk Cloud Platform trial stack, one node). On a source with
> the Receiver's field profile, indexed under its original sourcetype, detections, tag, field and CIM
> data model searches run as typed, without `tx`: on 199,464 Windows Security XML events they returned
> the same results as on the raw events in 0.37 to 0.90 of the raw time, and on 197,430 application
> log lines a field search took 0.50 s against 0.57 s and a `stats` 0.50 s against 1.17 s. `tstats` and
> counts by index, host, source or `tenx_sourcetype` read any compact event as indexed. Free-text
> search through `tx`, on any source, reads the original text: it expands the events its words select,
> at about 1.6 s per search plus 0.22 ms per compact event read on 197,430 application log lines (20
> events returned in 1.65 s against 0.17 s raw, and 2,731 events in 2.26 s against 0.21 s), and at
> 2.1 to 2.3 s per search plus 0.25 to 0.55 ms per selected event on the Windows Security sets. A `tx`
> search with no narrowing word expands every event in range. On a source without a field profile,
> counts through `tx` took 7 to 13 times the raw time, and field comparisons and tags up to 182 times (256 times for the tag search written through `tx` on the profiled Windows
> set, which takes it as typed; on the profiled classic Windows set, `EventCode=4670` written through
> `tx` took 417.9 s against 0.7 s raw over 559,673 events, and 0.7 s typed); the field profile is the setup under which they run as typed. Alerts compiled
> on the Alerts page run as native SPL. Tables, processor time and per-event figures:
> https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#search-cost-on-compact-events
>
> **Network**: the app makes no outbound calls. It talks only to the local splunkd.
>
> Full documentation: https://doc.log10x.com/apps/receiver/compact/splunk/
>
> How it works, with the measurement: https://www.log10x.com/blog/cutting-splunk-log-storage/

**Installation**

> 1. Choose where the Receiver runs. When the source's raw events depend on a heavy forwarder's
>    index-time masks, `nullQueue` filters or index routing, the Receiver runs beside that heavy
>    forwarder, which applies those rules before compaction and needs no HTTP Event Collector
>    token (https://github.com/log-10x/splunk-app/tree/main/tenx-for-splunk#receiver-beside-a-heavy-forwarder).
>    Otherwise it runs beside Fluent Bit or Fluentd, which sends to the HTTP Event Collector.
> 2. Install the app on the search heads and on the instances that parse compact events, and
>    restart Splunk.
> 3. Create an index named `tenx_dml` for templates. On the HTTP Event Collector route, create
>    two tokens: one with sourcetype `tenx_dml_raw_json` and index `tenx_dml` for templates, one
>    with sourcetype `tenx_encoded` and your index for compact events.
> 4. Deploy the 10x Receiver (https://doc.log10x.com/apps/receiver/deploy/) in the chosen
>    arrangement, started with the arguments `receiverOptimize true`, `varMaxRecurIndexes 0`,
>    `timestampZone UTC`, `timestampMaxPerObject 1` and `groupJoinLines false`.
> 5. Set the `tenx-events` macro to your compact index: Settings > Advanced search > Search
>    macros, for example `index=my_compact_index (sourcetype::tenx_encoded OR tenx_sourcetype::*)`.
>    The `::` form matches indexed fields, and `tenx_sourcetype::*` finds compact events indexed
>    under their original sourcetype. Every `tx` search, the Overview and Health pages and the
>    field replay searches start from this macro, so it decides which indexes they read.
> 6. To load templates indexed before the app was installed, run once as an admin:
>    `| makeresults | sendalert tenx_dml_to_kv param.from=0`
>
> After upgrading the app, restart Splunk so Splunk Web serves the updated dashboard script.
>
> Step-by-step guide: https://doc.log10x.com/apps/receiver/compact/splunk/

**Troubleshooting**

> - **Overview and Health show zero events.** Set the `tenx-events` macro to your compact index
>   and sourcetype, keeping `OR tenx_sourcetype::*` as in step 5.
> - **A search returns zero events.** Write `tx` in front of the search terms, with `earliest=`
>   and `latest=` before it, or run it from a classic dashboard in an app that carries
>   `dashboard.js`.
> - **A `tx` search stops with a message.** Move `earliest=` and `latest=` before `tx`; remove
>   a comma after it or put the text in quotes.
> - **A search is refused.** The message names the cause; the detail is in
>   `$SPLUNK_HOME/var/log/splunk/tenx_search_command.log` or `tenx_search_handler.log`.
> - **Events show as `~hash,value,...`.** The template has not reached the KV Store yet. The
>   Consume KV saved search runs every five minutes; Health counts the templates received and
>   not yet stored.
>   Templates indexed before the app was installed need one run of
>   `| makeresults | sendalert tenx_dml_to_kv param.from=0`.
> - **An event stays compact and carries `tenx_expand_refused`.** Its template cannot be
>   expanded exactly. `back-reference` means the Receiver needs `varMaxRecurIndexes: 0`;
>   `multiple-timestamps` means it needs `maxPerObject: 1`.
> - **Behavior unchanged after an upgrade.** Restart Splunk so Splunk Web serves the new
>   dashboard script.

**Categories**: DevOps; IT Operations; Security, Fraud & Compliance

## Media

Upload in this order, from `splunkbase/screenshots/`; Splunkbase takes up to five images at 1200 by
900 and no captions. They were taken on Splunk Cloud Platform 10.7 against 2.3 million compact
Windows Security and FortiGate events.

1. `1_overview.png`: Overview, compact events per index and source type and the reduction of the event text, template records not counted
2. `2_health.png`: Health, the checks from compact events arriving to compact events expanding
3. `3_tx_search.png`: a `tx` search on a compact FortiGate index
4. `4_data_model.png`: the Authentication data model on the raw and the compact Windows index
5. `5_compile_alert.png`: Compile Alert

Repository name: `log-10x/splunk-app`. Repository URL: https://github.com/log-10x/splunk-app

## Contact

| Field | Value |
|---|---|
| Developer support | I will support my app: support@log10x.com |
| Contact notes | Issues and feature requests: https://github.com/log-10x/splunk-app/issues |

## Release information

| Field | Value |
|---|---|
| Version | 1.3.6, read from the package |
| Splunk platform compatibility | 9.4, 10.0, 10.2, 10.4, 10.6, 10.7, 10.8 |
| CIM | 8.8.0 (Splunk Enterprise 10.4.3, Splunk Cloud Platform 10.7) and 8.9.0 (Splunk Cloud Platform 10.8) |
| Log10x Receiver | 1.1.181 through 1.1.183 |

Checked on each platform line:

| Platform | Checked |
|---|---|
| Splunk Enterprise 9.4.15, 10.0.12, 10.2.9, 10.4.3 and 10.6.0.5 | Fresh installs of 1.3.0 |
| Splunk Enterprise 9.4.18 and 10.6.2.5 | Fresh installs of 1.3.2 |
| Splunk Cloud Platform 10.7.0.5 | Upgrade installs of 1.3.2 over 1.3.1 and of 1.3.4 over 1.3.2; the data-model and `tx` run in the checks below |
| Splunk Cloud Platform 10.8.0.2 | 1.3.5; the load and `tx` run in the checks below |

Splunk ships on-premises releases every other minor; the odd minors, such as 10.7, run only on
Splunk Cloud Platform.

**Release notes**

Paste the block for the version being uploaded. Splunkbase keeps notes per release.

1.3.6:

> - A template record is stored only when its text gives its hash; the first text stored under a hash stays; refused records are listed. The saved search Template Store Integrity compares the store with the indexed template records, and Template Store Writes lists each write to the store with its user.
> - Calls to splunkd follow the certificate settings in server.conf.
> - The app writes no event into any index.
> - The Windows Security props settings name only transforms the app defines.
> - The dashboard hook routes the panel searches of this app's classic dashboards, except Overview and Health, and leaves a search that calls `tx` unchanged.
> - Keep Template Answers keeps the `tx` prefilter's template answers current for every role. The words it reads from `tx` searches are stored where only admin and sc_admin read them.
> - Recompile Compiled Alerts skips a pass when nothing it reads changed, runs one pass at a time, and starts after a Consume KV run that stores a new template.
> - A confirmed review carries to recompiles of the same search; a new review reason waits for confirmation.
> - On a new install, the field replay rebuilds over every index time once and records the rebuild.
> - Health compares the template store with the template index when check 7 is chosen, reads only the Consume KV record, and says for each record not stored whether its hash has a stored text.
> - The search report tells compact events indexed as `tenx_encoded` apart from those indexed under their original sourcetype.
> - The Alerts page button reads "Confirm and save".
> - The documentation adds Splunk licence terms, setup by Splunk pricing type, search cost by source setup, index size by field profile, a `collect` search that re-expands history to raw events, index-time rules on compact events, and measurements at 559,673 and 1,120,630 events on Splunk Cloud Platform.

1.3.5:

> - While the field replay records no original sourcetype, as on a new install, its rebuild reads the compact events of every index time, through `tstats` and a sample of the most recent, so `tx` gives the add-on fields of events indexed before the install too.

1.3.4:

> - One search macro, `tx`: it expands compact events and gives each event its original source type's add-on fields (aliases, calculated fields, lookups, tags). It runs only the add-on rules a search reads, and only those of the source types the searched indexes hold.
> - Fields the sender attaches to compact events hold one value each, however long ago the events were indexed.

1.3.2:

> - Overview and Health run with the default `tenx-events` macro, which names compact events by their indexed source type.
> - `tx` reads its stored search plans with a new internal command instead of `map`, which Splunk flags as a risk in a search opened from a link.

1.3.1:

> - The app opens on Overview: compact events for the chosen time range, the event text volume they save and the reduction, per index and source type. A row opens a `tx` search of that source.
> - Health replaces Diagnostics: six checks, from compact events arriving to every event expanding, including that a search returns the same event as was indexed.
> - The app's navigation holds four pages: Overview, Health, Search and Alerts.
> - Through the field replay, an alias of a field that only a lookup sets equals raw, empty where the raw event has none, such as the Windows add-on's `category` and the FortiGate add-on's `vendor_transport`.

1.3.0:

> - An add-on's data models and `tstats` can read compact events: one `props.conf` line indexes each event under its original sourcetype, with the fields its Receiver attaches. This needs the Receiver at release 1.1.183 or later.
> - `tx` also returns the raw events of the same sources, such as those indexed before the Receiver, that the new `tenx-raw-events` macro names.
> - Events the Receiver sends as their own text, in the same stream as compact events, come back as they are through `tx`, the dashboards and compiled alerts.
> - A Universal Forwarder can read compact events from files that carry the fields the Receiver attaches and each event's time.
> - A `tx` word search keeps its answer for each word, so a later search for the same word reads only the templates stored since.
> - In a search that transforms its events, the field replay applies only the rules that produce the fields the search reads, at the top level and inside `union`.
> - Compact events index the Receiver's pattern hash `tenx_pattern`, pattern name `message_pattern` and level `severity_level` when their record holds them, so `| tstats count where index=<index> by tenx_pattern` counts by pattern without expansion.
> - The README shows how Fluent Bit sends the Receiver's events to the HTTP Event Collector with their attached fields as indexed fields, which the data models of the Windows and FortiGate add-ons read.
> - `tx` returns an empty or whitespace-only line as its own text.
> - Template records piped to `| sendalert tenx_dml_to_kv` are each read from their `_raw`, so every template is stored under its own hash.
> - Requires the Log10x Receiver at release 1.1.181 or later and Splunk Enterprise 9.4 through 10.6. After upgrading the app, restart Splunk.

## Checks run on this package

Each row names the release of the app it was run on.

| Check | Result |
|---|---|
| 1.3.6 unit tests | 2,971 passed |
| 1.3.5 with Receiver 1.1.183 on Splunk Cloud Platform 10.8.0.2, one node: 8,311 Windows Security events in XML and 197,430 OpenTelemetry demo lines, each sent raw and compact through the HTTP Event Collector, and 199,464 Windows events made of the 8,311 copied 24 times, compact under `XmlWinEventLog` with the Receiver's Windows XML field profile | every event indexed on each side (8,311, 197,430 and 199,464); 5,244 of 5,244 templates stored; through `tx`, every compact event expanded, none refused; the 199,464 profile events indexed as `XmlWinEventLog` with `EventCode` indexed on every one |
| 1.3.5 licence bytes with Receiver 1.1.183, from the event text sent to the HTTP Event Collector, template records counted | Windows Security in XML, 8,311 events: 10,744,067 bytes raw against 1,983,272 compact plus 2,404,772 of template records, 59.2% less; OpenTelemetry demo, 197,430 events: 214,841,731 against 74,802,265 plus 2,889,931, 63.8% less |
| 1.3.6 template hash check, run offline with this release's code on the template records Receiver 1.1.183 indexed on Splunk Cloud Platform 10.8.0.2 in the runs above, and the searches of Template Store Integrity and Template Store Writes run on that stack | the template hash Consume KV computes equals the Receiver's on 9,004 of 9,004 indexed template records and 5,244 of 5,244 stored; Template Store Integrity returns no row; Template Store Writes lists each batch write of Consume KV with its user, record and status 200 |
| 1.3.6 on Splunk Cloud Platform 10.8.0.2, one node, with the sets above: the jobs each search started, from `_audit`; events and bytes each job read; index size from `dbinspect`; an Overview row click; a compiled alert with no keyword; the template store | `EventCode=4670` over 559,673 classic Windows events: 417.9 s through `tx` against 0.7 s raw, and 559,673 events and 112,621,574 bytes read through `tx` against 2,673 events and 568,576 bytes typed; a `tx` field search started the search and three subsearch jobs; one Rebuild Field Replay run started 23 jobs that scanned 8,250,766 events, and the other four scheduled searches 1 to 3 jobs a run that scanned none; hot buckets with the profile against raw: classic Windows 78.2 against 95.4 MB, FortiGate traffic 214.1 against 137.1 MB, Windows XML 44.3 against 23.6 MB, application logs 15.0 against 26.7 MB; an Overview row over all time read 522,170 events in 178.9 s; the no-keyword alert read 199,464 events in 72.0 s without a profile and compiled to the typed search, 0.7 s as raw, with the profile; 20,638 template records indexed for 6,753 stored templates (https://github.com/log-10x/splunk-app/blob/main/tenx-for-splunk/README.md#events-scanned) |
| 1.3.6 relay lines on Splunk Cloud Platform 10.8.0.2: 10,000 Windows Security XML events posted to `/services/collector/raw` under the app's relay stanzas, so the indexer parses them as for a Universal Forwarder, with the attached fields in `meta` (built in the README's `key::"value"` form, no Receiver in the run) and without, beside the same events raw | `license_usage.log`: 12,879,646 bytes raw; 2,404,444 compact with the fields and 2,404,444 without, the event text alone in each, with the 6,377,859 bytes of field text not counted; through `tx`, all 10,000 events with the raw text less line ends, time and host |
| 1.3.5 re-expansion to raw with Receiver 1.1.183 on Splunk Cloud Platform 10.8.0.2: the 8,311 Windows Security events in XML, read through `tx` and written with `collect output_format=hec` into a new index | 8,311 of 8,311 equal a raw event in `_time`, host, source and sourcetype, and in text with LF line ends and a final LF, as Fluent Bit read them (7,652 with CR LF line ends in the file); 10,744,702 bytes counted for the re-expanded events against 10,744,067 for the same events indexed raw |
| 1.3.0 unit tests | 2,778 passed |
| 1.3.0 AppInspect, offline: precert, cloud, private_victoria | 0 errors, 0 failures; warnings 6, 5 and 6 in that order |
| 1.3.0 with engine 1.1.183 on Splunk 9.4.15, 10.0.12, 10.2.9, 10.4.3 and 10.6.0.5, each a fresh install: 8,311 Windows Security events in XML with the Receiver's Windows XML field profile and 5,000 OpenTelemetry demo lines | the same on each version: no error from the app's code in `splunkd.log`; 4,788 of 4,788 templates stored; `tx` returns every event with its original text; 8,311 of 8,311 compact Windows events indexed as `XmlWinEventLog` with 42 of 42 attached fields; Windows `_time` equal to the event's `SystemTime` on every event; the Analytics and Diagnostics panels run with no error; `live_endpoints` 3 of 3 and `live_tx_command_cr` 7 of 7. `live_tx_in_subsearch`, the field replay inside `union` included: 80 of 80 on 9.4.15, 10.4.3 and 10.6.0.5 |
| 1.3.0 data models with engine 1.1.183 on Splunk 10.4.3, against the same events indexed raw | Windows Security in XML (Authentication, Change), Windows Security as classic text (Authentication, Change, Endpoint) and FortiGate (Network_Traffic): equal counts, and no table differs through `tstats`, accelerated and not, or `datamodel` search |
| 1.3.0 on Splunk Cloud Platform 10.7 with CIM 8.8.0, the Windows add-on 12.0.0 and the FortiGate add-on 1.6.10: 299,196 Windows Security events in XML, 1,000,000 as classic text and 1,000,000 FortiGate events, each indexed raw and compact | every table of the Authentication, Change, Endpoint Processes and Network_Traffic data models equal to raw; through `tx`, text, time, host and source equal to raw on every Windows XML and FortiGate event |
| 1.3.5 on Splunk Cloud Platform 10.8.0.2, one node, with CIM 8.9.0 and the Windows add-on 12.0.0: 199,464 Windows Security events in XML (8,311 events copied 24 times with shifted times and record ids) and their compact events from Receiver 1.1.183 with the `windows-security-xml` profile, sent through the HTTP Event Collector and indexed under `XmlWinEventLog` by the `props.conf` line set through the REST API as sc_admin; the same events indexed raw | 199,464 of 199,464 compact events indexed as `XmlWinEventLog`, `EventCode` indexed on each; searched without `tx`, the same counts as raw: `tag=authentication action=failure` 2,400 events, `EventCode=4625 \| stats count by user` 50 rows, `tstats summariesonly=false` over Authentication 3,696 events and over Change 8,448 events |
| 1.2.2 search report on Splunk 10.4.3 with the Windows add-on 12.0.0, the AWS add-on 8.3.1, the FortiGate add-on 1.6.10 and CIM 8.8.0: 117 saved searches, 18 of them ESCU detection base searches, and two dashboards, one Simple XML and one Dashboard Studio, over 8,311 Windows Security, 5,000 CloudTrail and 10,923 FortiGate events (132 objects), each run on the events indexed raw and on the same events compact as `tenx_encoded`, as written or with the report's edit | Every object the report gives as unchanged or needing a macro in front of its search terms returns the same number of events or rows as on raw (58 on Windows, 16 on CloudTrail, 13 on FortiGate). Of the limits, punct, `tstats` on sourcetype, `NOT CASE()` (more events), and event time on CloudTrail and on FortiGate return other results than raw; a comma after the macro stops the search with its message; the rest return what raw returns on these events. Read over REST and from the files, the report gives the same verdicts and edits on every object |
| 1.2.1 unit tests | 1016 passed, among them the field replay, the field map and its fail-safe, field comparisons written with spaces, the index time of template records, the Consume KV window, and the term that selects a template whose hash contains `*` |
| 1.2.1 AppInspect 4.4.0: default, cloud, future, private_victoria, private_classic | 0 errors, 0 failures, 0 future failures; warnings 6, 5, 0, 6, 6 in that order |
| 1.2.1 as packaged on Splunk 10.4.3, upgraded in place over 1.1.7 with Splunk's app install; Windows Security, OpenTelemetry demo and synthetic key=value events with their templates | every stored template kept; 64 of 75 searches unchanged; 10 now equal raw; one, a wildcard inside a word (`Se*Privilege`), follows the limit stated in the README: 3 events on raw, 662 through `tx`; after the upgrade step, records sent with 2022 event times are stored and their events expand (200 of 200) |
| 1.2.1 as packaged, fresh install on Splunk 9.4.15, 10.4.3 and 10.6.0.5; the same events | no error from the app in `splunkd.log` outside Splunk's restarts and the one line Splunk writes for each search the app stops; the 75 `tx` searches return the same events on all three versions; 16 field comparisons with and without spaces equal the same 5,500 events indexed raw; the field replay on 662 Windows Security events gives the raw counts of tags, event types, `EventCode` and `action` |
| 1.2.1 with engine 1.1.180 on Splunk 9.4.15, 10.4.3 and 10.6.0.5, through Fluent Bit 5.1.5 and the Receiver, the add-ons as downloaded, against the same events indexed raw | Windows Security, 662 and 7,649 events: text equal on every event; field replay 181 of 181 and 75 of 75 fields equal on every event; 18 of 18 detection base searches. AWS CloudTrail, 25,566 events: text equal on every event; field replay 607 of 607 fields equal on 25,534 events; 64 of 64 detection base searches with the field replay. FortiGate, 239 events sent by log type: field replay 393 of 393 fields equal |
| 1.1.7 unit tests | 397 passed, among them each of the 1.1.7 changes: the field extraction and the highlight in `tx`, unpadded date letters, epoch timestamps, and refreshing a stored template whose derived fields changed |
| 1.1.7 as packaged on Splunk 10.4.3, upgraded in place over 1.1.6; nine log shapes (Apache, Proxifier, Kubernetes JSON, Java with stack traces, key=value application logs, BSD syslog, CSV, Windows event text, and lines with `$`, `/`, `~`, quotes, Unicode, tabs, leading zeros, UUIDs and 8 KB values), each encoded by edge-10x 1.1.142 and indexed raw beside its compact form | every line expands back as it was; the fields of every single-line event equal Splunk's own on the raw line (21,804 events); 25 of 25 key=value field searches and 155 of 162 word, value, phrase, OR, NOT and wildcard searches return the raw lines exactly, the other 7 differing only where lines are grouped into one event or a number sits inside a timestamp; one run of the template load after the upgrade rewrites the records stored by 1.1.6 |
| 1.1.7 as packaged, fresh install on Splunk 9.4.15 and on 10.6.0.5; eight of the same log shapes | every line expands back as it was; fields equal Splunk's on 10,825 events; 11 of 11 field searches as raw; `status=600` on key=value text found; no search highlights every event; the risky-command check, the Search app, both stops, an unpadded syslog day and an epoch timestamp as on 10.4.3 |
| 1.1.7 AppInspect 4.3.1: default, cloud, future, private_victoria, private_classic | 0 errors, 0 failures |
| 1.1.6 unit tests | 386 passed, among them the parser of the words after `tx`: Splunk's precedence, `IN`, `TERM()`, `CASE()`, escaped quotes, and the cases that select every event in range |
| 1.1.6 as packaged, upgraded in place over 1.1.5's configuration on Splunk 10.4.3; the OpenTelemetry demo sample, 20,120 compact events, truth from the same lines indexed raw | 41 searches typed as `` `tx` <search> ``: 31 return the raw lines exactly, 8 differ only where lines are grouped into one event (a stack trace is one event), and an unquoted comma stops with its message; a time window after `tx` stops with its message and before it returns the window's 60 events of 60 |
| 1.1.6 `tx` contexts on Splunk 10.4.3 | passes Splunk's risky-command check (the one Dashboard Studio and search links apply); runs from the Search app; inside `append` and wrapped in another macro it expands every event in range with a warning and returns the same counts; a role with only the `search` capability, a scheduled search, and searches of 1, 10, 60 and 200 KB return the same counts |
| 1.1.6 as packaged, fresh install on Splunk 9.4.15 and on 10.6.0.5; the same 20,000 compact events and their 2,988 templates | the app loads as 1.1.6; `tx` returns 1,974, 688 and 468 for a word, a phrase and an OR, as on 10.4.3, with each event expanded to its original line; passes the risky-command check and runs from the Search app; a comma or a time modifier after `tx` stops with its message (9.4 shows it as an error with no events, 10.6 fails the search) |
| 1.1.6 AppInspect 4.3.1: default, cloud, future, private_victoria, private_classic | 0 errors, 0 failures |
| AppInspect 4.3.1: default, cloud, future, private_victoria, private_classic | 0 errors, 0 failures, 0 future failures |
| Splunkbase file standards: one root folder, no hidden or compiled files, no `local/` | met |
| 46 checks per version on a fresh install of 1.1.2: search matrix, saved search, refusal, both dashboards, the hook, the search bar, navigation, scheduled recompile | 46 of 46 on 9.4.15, 10.0.10, 10.2.7 and 10.4.3 |
| Long compact events on Splunk 10.4.3, 1.1.3 upgraded in place over 1.1.2: the OpenTelemetry demo sample, 3,723 compact events, 11 over 10,000 bytes, the longest 25,472, sent through the HEC event endpoint, the HEC raw endpoint and a file input | every event stored whole; 5,000 of 5,000 lines expand byte-identical on each path |
| 1.1.4 on Splunk 9.4.15: 1.1.3 from Splunkbase (sha256 fe0e2ba2...) installed and filled, then upgraded in place to 1.1.4 | re-sending all 2,991 templates marks none; the same template hashes for 6 of 6 terms; `tenxsearch` equals the expanded truth on 3 of 3 (error 438, cartstore 1,974, NOT bootstrap 19,992) |
| 1.1.4 on Splunk 10.4.3 through the Receiver, 20,000 Kubernetes records of the OpenTelemetry demo, Fluent Bit and Fluentd configured as in the setup guide | every compact event carries the Kubernetes metadata as indexed fields; with Fluentd, 2,581 templates for 2,581 event hashes; all 12,868 compact events expand, 19,974 of 20,000 lines byte-identical, the other 26 being empty messages the Receiver does not return; licence usage 1,427,624 bytes against 3,479,139 for the same records sent message-as-event with the metadata as fields |
| 1.1.4 `tx` on Splunk 10.4.3, the same 20,000 events | equals the expanded truth on 17 of 17 searches, among them a quoted phrase with `NOT` and a parenthesised group, quoted field values, a subsearch and a time modifier, and equals `tenxsearch` on the 9 run through both; a phrase containing an escaped quote is refused by both commands; `\| tx` with no search fails with a message |
| 1.1.4 Recompile all managed alerts on Splunk 10.4.3: one alert saved as `\| tx ... \| stats count`, one as `\| tenxsearch ... \| stats count` | both converted to native SPL that ends in `\| stats count`, each returning 217, the expanded truth |
| 1.1.4 on Splunk 10.6.0.5, fresh install: the template set of the licence run published in log-10x/benchmarks (`splunk-license/`) and 20,000 compact events through the HEC event endpoint, truth from the same events decoded by the engine | `tx`, `tenxsearch` and the truth agree on 12 of 12 searches, among them a phrase with `NOT`, a parenthesised group, a field value, a time modifier and a subsearch; `\| tx` with no search and an escaped quote are refused with a message; `tests/live_endpoints.py` 3 of 3; Recompile all managed alerts converts a `\| tx` and a `\| tenxsearch` alert to native SPL ending in `\| stats count`, each returning 217, the truth |
| 1.1.5 event time on Splunk 9.4.15, 10.4.3 and 10.6.0.5, each a fresh install: the OpenTelemetry demo sample, 157,228 compact events from engine 1.1.139, truth from Splunk's own timestamp extraction on the same lines indexed raw | the same on each version: of the 134,668 events whose original line carries a timestamp Splunk recognizes, 134,340 get that time as `_time` to the second and 133,658 to the millisecond; the other 328 are lines without a full date (glog carries no year, three lines only a time of day) and three lines where Splunk reads a number as a time; events without a timestamp keep their index time; no field added to the index |
| 1.1.5 licence usage on Splunk 10.4.3: the licence run published in log-10x/benchmarks (`splunk-license/`), the OpenTelemetry demo sample through a Universal Forwarder, engine 1.1.139, 197,430 lines in 157,228 events | raw 214,841,731 bytes; compact events metered 74,338,244 bytes, exactly their raw text, with the event time set, and 2,988 template records 3,194,224; licence-metered reduction 63.9% |
| 1.1.5 timestamp rendering on Splunk 9.4.15, 10.4.3 and 10.6.0.5: 10,708 events at 2,677 instants, every ten minutes for 14 hours either side of the 2026 daylight-saving transitions plus every six hours through 2026, four timestamp formats, viewers in UTC, America/New_York, Europe/London, Australia/Sydney, Pacific/Chatham, America/Adak, Asia/Kolkata and Etc/GMT-4 | every line the UTC text in every zone on each version |
| 1.1.4 on Splunk 10.6.0.5: 1.1.3 from Splunkbase (sha256 fe0e2ba2...) installed and filled, then upgraded in place to 1.1.4 | re-sending all 2,991 templates marks none; 6 of 6 terms give the same count through `tenxsearch` on 1.1.3 and through `tx` and `tenxsearch` on 1.1.4, equal to the truth |
| 1.1.4 as packaged, with the `tx` examples naming the compact sourcetype, on Splunk 10.6.0.5, fresh install | the search assistant shows `\| tx index=app_logs sourcetype=tenx_encoded "connection refused" NOT retry`, and `\| tx` with no search names the same form; 2,991 templates in the KV; `tx`, `tenxsearch` and the truth agree on 6 of 6 searches; AppInspect 4.3.1: 0 failures and 0 errors on the default, cloud, future, private_app, private_classic and private_victoria tag sets, the same results as the package before the change |
| Unit tests, Python 3.9 and 3.13 | 327 pass |

Warnings AppInspect reports, none blocking: SplunkJS telemetry notice, Python 2/3 notice,
`collections.conf` present, `check_for_updates` set for a published app, Splunk SDK 2.1.1,
and the IPv4 address of the README's `TERM()` example.
The SDK is pinned to 2.x because 3.x does not run on Splunk 9.4.

## For the submitter

### Build the package

From the repository root:

```sh
rm -rf /tmp/sbpkg && mkdir -p /tmp/sbpkg
rsync -a --exclude 'local/' --exclude '__pycache__/' --exclude '*.pyc' --exclude '*.pyo' --exclude '.*' \
  tenx-for-splunk/ /tmp/sbpkg/tenx-for-splunk/
cd /tmp/sbpkg && COPYFILE_DISABLE=1 tar --format ustar -czf tenx-for-splunk-1.3.6.tar.gz tenx-for-splunk
```

### Submitting

1. Log in to Splunkbase with the company account that will own the listing, select
   **Submit an app**, and accept the Splunk Developer Agreement.
2. Fill in each section from this file, upload the package, and wait for AppInspect.
3. Add editors from the Editors page.
4. Publish.
