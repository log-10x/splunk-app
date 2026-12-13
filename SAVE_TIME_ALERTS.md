# Save-time alert compilation

A scheduled alert runs on the server, where the dashboard hook never fires. The app
compiles the alert's search once, when it is saved, into native SPL, and stores that. The
scheduler then runs an ordinary saved search with no Python between it and the data.

Alerts created on the **Alerts** page or the `/tenx-alert` endpoint are compiled, and, once
the **Compile Scheduled Searches** saved search is scheduled, the scheduled saved searches of
every app ([Compiling every scheduled search](#compiling-every-scheduled-search)). Otherwise an
alert saved the usual way from the search page runs its search as written on every run: with
the `tx` macro, its subsearches start the app's Python commands, `tenxprefilter` to find the templates that carry its words and `tenxjobfield` twice; with the
`| tx` or `| tenxsearch` command, every run proxies a nested job and writes each event out
through Python. Compiling avoids that cost.

## Compiling an alert

Open **Alerts** in the app's navigation, enter the search and a name for the saved search,
and select **Compile**. The view shows the compiled search, its strategy, and any reason
to review it. A clean result is saved at once. A result flagged for review is saved only
after **Confirm and save**, which also stores on the alert, as `tenx_confirmed_review`, a
digest of the search it confirmed and the reasons it was flagged for.

The page sends the search and the name alone. The schedule, time range, trigger condition and
actions are set on the saved search under **Settings > Searches, reports, and alerts**, or sent
with the search to the `/tenx-alert` endpoint below, which passes them to the saved search.
Saving to the name of an existing saved search changes its search and leaves its other settings
as they are.

A compiled alert selects events by the templates that matched its words when it was
compiled. A template that appears later, such as a new log statement after a deploy, joins
the alert when the alert is compiled again. The **Recompile Compiled Alerts** saved search
runs `| tenxrecompile skip_unchanged=true` at minutes 2, 17, 32 and 47 of every hour, at the end of a **Consume KV**
run that stores a new template, and when the field replay changes what the search rewrite
chooses for an index; each run compiles again, from the
search as written, every alert that the **Alerts** page or `/tenx-alert` compiled, in the app
it was written to and whoever owns it. A run stops after listing the alerts when no template was written since the
last run that compiled them all started, and nothing else a compile reads changed: the alerts,
the app's settings and field replay units, the app version, and the macros, event types and tags
the alerts' searches can name. An alert with a subsearch, or a last full run a day old, makes
it compile every alert, and `| tenxrecompile` run by hand always does. One run writes at a
time: a run that starts while the record `recompile_lock` of the `tenx_kv_state` collection names
another run ends without compiling, and a record left by a run that was stopped expires 10 minutes
after that run last renewed it. A run with an alert
to retry, a failed write or a template read that ran out of time leaves no record, so the next
run compiles every alert. An alert whose search does not compile keeps its last compiled
form and is compiled again when one of these inputs changes. A run reads the templates once for each distinct word of the alerts,
or takes the answer the `tx` prefilter keeps for the word where that answer is complete and
gives what the read gives, and every alert compiles to the text a read of its own gives. For each such alert, a run writes only the saved search's `search` text and
its `tenx_original_search` and `tenx_compiled_search` keys, in the alert's app and the namespace of its own scope (`nobody` for an alert shared with its app or with every app, the owner for a private one), and only
while that text still equals the compiled form the app last wrote: it applies a new compile
that differs from that form when the compile is clean, or when each reason it is flagged for
was confirmed for the same search, and it removes a `search` command stored ahead of the
alert's terms. A compile flagged for a reason that was not confirmed is not applied, and the
alert keeps its last compiled form until it is compiled and confirmed again on the **Alerts**
page. An alert edited by hand, a `| tx` or `| tenxsearch` saved search, and every other setting
of an alert, its schedule, time range and actions included, stay as they are.
**Recompile all managed alerts** in the view runs the same pass at once for the current
user, and also converts an existing `| tx ...` or `| tenxsearch searchstring="..."` alert
into a compiled one, with the rest of its pipeline.

The same actions are available at the `/tenx-alert` REST endpoint:

| Request | Result |
|---|---|
| `POST search=... name=... <alert attributes>` | Compiles and saves the alert |
| the same with `confirm=true` | Saves a result flagged for review, and stores the reasons confirmed |
| the same with `app=... owner=...` | Reads the search's macros in that app and saves the alert there for that owner, or, when that owner sees a saved search of that name shared with its app or every app, saves that shared search through `nobody`; without them, the app and owner of the request path, and this app for the caller when the path names none |
| `POST action=recompile` | Recompiles every managed alert |

The search as written is stored on the saved search as `tenx_original_search`.

## Compiling every scheduled search

The **Compile Scheduled Searches** saved search compiles the scheduled saved searches of every app,
such as the detections of a content app, with no step for each search. It ships unscheduled.
Scheduling it (**Settings > Searches, reports, and alerts**, **Edit Schedule**) turns it on; it then
runs `| tenxcompile skip_unchanged=true` at minutes 8, 23, 38 and 53 of every hour.

A run lists the scheduled, enabled saved searches of every app that the user it runs as can see, and
compiles each one the app does not manage yet in the app it lives in, as the `/tenx-alert` endpoint does
with `app` and `owner`. It leaves alone a search that calls `tx`, `tenxsearch` or a `tenx-` macro, a
real-time search, an accelerated report, the app's own saved searches, and a search whose
`tenx_auto_compile` is `off`. Dispatched through the REST API on Splunk Cloud Platform 10.8.0.2, the
saved search as shipped ran as `splunk-system-user`, and compiled detections of two apps whose macros
were shared with every app (see
[Detections Compiled in One Pass](tenx-for-splunk/README.md#detections-compiled-in-one-pass)).

A run compiles only a search that can read compact events. A run skips the saved searches of the apps
that ship with Splunk for the platform's own work, such as `splunk_instrumentation`,
`splunk_instance_monitoring` and `splunk_monitoring_console` (the list is `SPLUNK_APPS` in
`bin/tenx_compile_pass.py`). A run also skips a search whose leading search, with its macros expanded,
names only indexes that hold no compact events, or only sourcetypes that compact events do not have.
Internal indexes (a name that starts with `_`), `summary` and `history` hold none. Once the field replay
has recorded where compact events are (`tenx_replay.conf`), an index or sourcetype outside that record
holds none when a `tstats` over all time finds no compact event in it; a sourcetype compact events are
registered as, or an original sourcetype the record lists, can hold them. A search that names no index
and no sourcetype, names one with a wildcard such as `index=*` or `index=m_*` or as an exclusion such as
`index!=x` or `NOT index=x`, or holds a subsearch that reads compact events, is compiled. A skipped
search is left as written and is not listed on the Health page.

| Compile | What the run does |
|---|---|
| NATIVE, clean or flagged only for the reasons below | Writes the compiled search |
| PASSTHROUGH, not flagged | Leaves the search as written |
| NATIVE flagged for another reason, PASSTHROUGH flagged, REJECTED | Leaves the search as written, and lists it on the Health page |
| RETRYABLE | Leaves the search to the next run |

A run applies these review reasons without a person: `NOT`, no keyword terms, every keyword negated or
cut short, a keyword's lookup cut short, and no template matching a keyword. Each names a cost of a
compile that returns the events the search returns: the compiled search reads more compact events, or
matches a word as a variable value until a template carries it. A field condition depends on the expanded
event carrying the field. A run applies it only where the compiled search runs the field replay of the
original sourcetypes, which gives the expanded event their extractions, aliases, calculated fields and
lookups (see [Fields of the Original Sourcetype](tenx-for-splunk/README.md#fields-of-the-original-sourcetype)).
Without the replay, a field that only one of those rules gives is absent and the search would find
nothing, so a person decides. A PASSTHROUGH that names or reads compact events would run on their
compact text, and is never written by a run.

To write a search, a run stores `tenx_original_search`, `tenx_compiled_search`, the reasons it applied as
`tenx_confirmed_review`, a digest of the search the app ships for it in its `default/savedsearches.conf` as
`tenx_shipped_search`, and `tenx_auto_compile = applied`, then the compiled search, through the
`configs/conf-savedsearches` and `saved/searches` endpoints of the saved search's own app, with the rights
of the user the run runs as. A search shared with its app or with every app is written through the `nobody`
namespace of the app that holds it, and a private search through its owner's, so a run changes the saved
search itself; a private copy and a shared search of the same name are two searches, each written in its
own scope. When the search write fails, the keys are emptied again.
**Recompile Compiled Alerts** then keeps the search current, and applies a later compile flagged only for
the reasons a run applies. A search a person edits after a run compiled it is compiled from its new text at
the next run.

A compiled search is the local copy of the saved search in its app, and the search the app ships stays in
the app's `default/savedsearches.conf`. When an update of the app changes that search, and the saved search
is still the compile of the search recorded in `tenx_shipped_search` or that search as written, the next run
of **Recompile Compiled Alerts** compiles the new search by the rules of a first run, and counts it as
`shipped_updated`. A compile a first run writes is written. Otherwise the new search becomes the saved
search as written, and **Compile Scheduled Searches** treats it as a search a person edited, so a search
left for a person is listed on the Health page. A compile to retry is tried again at the next run, and a
search a person edited keeps the person's text. Both passes read the file on the search head they run on; on
a one-node Splunk Enterprise 10.6.2.5 the `splunk` user read that file and its search matched the saved
search's text.

A run takes the record `recompile_lock` as Recompile Compiled Alerts does, so the two never write at once,
and stops after listing the searches when nothing it reads changed since its last full run, by the same
test. It returns one row for each search it compiled or looked at: app, owner, name, strategy, action
(`compiled`, `passed`, `skipped`, `listed`, `retry` or `error`) and reason, which for a skipped search names the rule. `| tenxcompile dry_run=true` returns the
same rows and writes nothing. `app=<app>` and `names="<wildcard>"` limit a run to the saved searches of one
app, or whose names match; such a run records nothing for Health or for the next scheduled run.

`| tenxcompile restore=all` puts back every search a run compiled, and
`| tenxcompile restore="<name>" app=<app>` one compiled search: its `tenx_original_search`, or the new search
its app ships for it, becomes its search again, unless a person edited it since, the other keys are emptied, and `tenx_auto_compile` is
set to `off`, so later runs leave it as written. The search a restore writes stays the local copy of the saved
search, so a search put back as its app ships it keeps `tenx_shipped_search`, and **Recompile Compiled Alerts**
writes a later search of the app as written while the saved search still equals the recorded one. Setting
`tenx_auto_compile = off` on any saved search keeps runs away from it.

A run decides from the compile alone, before any search runs. Over 87 Windows Security detections of
Splunk's security_content, on compact events indexed under their original sourcetype, one run compiled
the 72 whose leading search reads the `wineventlog_security` macro and left the 15 `tstats` detections
as written, and 86 of 87 then returned the raw index's rows with the wide field list and 76 of 87 with
the shipped one;
[Detections Compiled in One Pass](tenx-for-splunk/README.md#detections-compiled-in-one-pass) gives the
stack, the events and each difference.

## Strategies

| Strategy | When | Stored | HTTP |
|---|---|---|---|
| NATIVE | The search selects a compact sourcetype or source | The compiled search | 200 |
| PASSTHROUGH | The search does not touch compact data | The search unchanged | 200 |
| RETRYABLE | The template lookup failed | Nothing; the existing alert is kept | 503 |
| REJECTED | The search cannot be parsed or compiled | Nothing | 422 |

## The compiled form

`index=main sourcetype=tenx_encoded payment declined` compiles to:

```spl
index=main sourcetype=tenx_encoded ("payment" OR ("~h_pay" OR "~h_pay2")) AND ("declined" OR ("~h_pay2"))
| eval tenx_passed=if(match(_raw, "^~"), null(), 1) | `tenx-inflate`
| `tenx-whole-hide` | fields - _kv | extract | `tenx-whole-restore`
| eval tenx_xml=if(match(_raw, "^\s*<"), _raw, null()) | spath input=tenx_xml
| fields - tenx_xml, tenx_hash, tenx_var_0, tenx_vars, tenx_hint
| search payment declined
```

Each word matches either as a variable value in the compact event or through the hashes of
the templates whose text carries it. After expansion, `extract` extracts the fields of the
expanded text with the event's own extraction rules, `spath` reads an XML event's paths, and
the original terms run again, so the alert returns exactly the events the search
returns on the original lines. The rules are the same as for interactive search; see
`tenx_search_builder.py`. This is the form on an install where no compact event carries
`tenx_sourcetype`; where compact events carry it, the field replay of their original
sourcetypes runs between `tenx-inflate` and `extract`.

A field condition is applied after expansion, on the fields those steps give the expanded
event:

```spl
... | fields - tenx_xml, tenx_hash, tenx_var_0, tenx_vars, tenx_hint | search level=error | search payment
```

`NOT` is applied after expansion as well: `payment NOT declined` prefilters on `payment`
alone and then excludes `declined` from the expanded events.

## Results flagged for review

A NATIVE result is flagged, and saved only on confirmation, when one of these applies. The
compiled search returns the same events; the flag names its cost or dependency:

| Flag | Why |
|---|---|
| The search uses `NOT` | The exclusion does not narrow the prefilter, so the search scans wider |
| No keyword terms, such as `status=500` alone | No prefilter; every run scans the whole compact sourcetype |
| Every keyword is negated or its lookup was cut short | The same full scan |
| A keyword's lookup ran out of time or matched more templates than can be fetched | That keyword is left out of the prefilter |
| No template matches a keyword | The alert fires only when the word appears as a variable value |
| A field condition | It depends on the expanded event carrying the field, from its own extraction rules, an XML path or the field replay |

A PASSTHROUGH result is flagged when the search still names a configured compact
sourcetype or source, by name or by a matching wildcard such as `sourcetype=tenx_*`.
Detection reads the sourcetype and source named in the search. A search that names no
compact sourcetype or source, such as one that selects compact data by eventtype, index alone
or macro, is checked with a `tstats` count of the configured compact sourcetypes and sources
in the indexes it names, in the user's default indexes when it names none, or in every index
when its indexes cannot be read. A search that names an original sourcetype is checked with a
`tstats` count of compact events whose `tenx_sourcetype` is that sourcetype. When the count
finds compact events, the PASSTHROUGH result is flagged; when it finds none, the search
compiles as PASSTHROUGH without a flag.

## Time

The alert's time range selects on `_time`, which for a compact event is the time in its
original line wherever the template has a timestamp, and the time Splunk indexed it
otherwise; an event marked `tenx_time=sender` keeps the time its sender gave it. See [Event time on compact events](README.md#event-time-on-compact-events).

## Permissions

`/tenx-alert` requires authentication and makes every Splunk call with the caller's own
session. Alert attributes in the request are passed through to `saved/searches`, so
Splunk accepts only the attributes the caller's role may already set, and the stored
search runs as its owner. The endpoint grants no privilege the caller lacks. Template
hashes are quoted and escaped before they enter the compiled search.

## Tests

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r tests/requirements-test.txt
pytest tests/
```

`tests/support/local_search_manager.py` stands in for Splunk's parser and the template
lookup, so the compiler runs end to end against a local template store without a Splunk
instance.
