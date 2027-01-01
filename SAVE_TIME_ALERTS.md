# Save-time alert compilation

The Log10x App compiles a scheduled alert's search once, when the alert is saved, into native SPL. A compiled alert runs as an ordinary saved search, with no Python at run time, and reads compact events.

## Compiling an alert

1. Open **Alerts** in the app's navigation.
2. Enter the search and a name for the saved search, and select **Compile**.
3. Read the compiled search, its [strategy](#strategies) and any reason to review it. A clean result is saved at once.
4. For a result [flagged for review](#results-flagged-for-review), select **Confirm and save**.
5. Set the schedule, time range, trigger condition and actions under **Settings > Searches, reports, and alerts**.

Saving to the name of an existing saved search changes its search and leaves its other settings as they are.

### Keeping alerts current

The app checks compiled alerts every 15 minutes and when new templates are stored, and compiles again those that need it. An alert edited by hand stays as it is.

**Recompile all managed alerts** on the Alerts page runs the same pass at once, and converts an existing `| tx ...` or `| tenxsearch searchstring="..."` alert into a compiled one.

An alert whose new compile is flagged for a reason nobody confirmed keeps its last compiled form. Compile and confirm it again on the Alerts page.

## Compiling every scheduled search

The saved search **Compile Scheduled Searches** compiles the scheduled searches of every app, such as the detections of a content app. It ships unscheduled.

1. Preview what a run would do. This writes nothing:

   ```spl
   | tenxcompile dry_run=true
   ```

2. Turn it on under **Settings > Searches, reports, and alerts**: choose **Edit Schedule** on that search.
3. Open the Health page, which lists the searches left for a person to decide.

To put every compiled search back as written:

```spl
| tenxcompile restore=all
```

| Option of `tenxcompile` | What it does |
|---|---|
| `dry_run=true` | Lists each search and what a run would do with it, and writes nothing |
| `app=<app>` | Limits the run to the saved searches of one app |
| `names="<wildcard>"` | Limits the run to saved searches whose names match |
| `restore=all` | Puts back every search a run compiled |
| `restore="<name>" app=<app>` | Puts back one search, and later runs leave it as written |

To keep runs away from one saved search, set `tenx_auto_compile = off` on it.

### What a run does with each search

| Compile | What the run does |
|---|---|
| NATIVE, clean or flagged only for its cost | Writes the compiled search |
| NATIVE, flagged for a field condition | Writes it where the app replays the add-on's field rules, and otherwise lists it on the Health page |
| PASSTHROUGH, not flagged | Leaves the search as written |
| PASSTHROUGH flagged, or REJECTED | Leaves the search as written, and lists it on the Health page |
| RETRYABLE | Leaves the search to the next run |

- A run skips searches that read no compact events, and the apps that ship with Splunk.
- It leaves alone real-time searches, accelerated reports, and searches that already call `tx`.
- A compiled search is the local copy of the saved search in its own app.
- When an app update changes a search, **Recompile Compiled Alerts** compiles the new version at its next run.

## Results flagged for review

A flagged NATIVE result returns the same events as the search. The flag names its cost or what it depends on:

| Flag | Why |
|---|---|
| The search uses `NOT` | The exclusion does not narrow the prefilter, so the search scans wider |
| No keyword terms, such as `status=500` alone | No prefilter; every run scans the whole compact sourcetype |
| Every keyword is negated or its lookup was cut short | The same full scan |
| A keyword's lookup ran out of time or matched more templates than can be fetched | That keyword is left out of the prefilter |
| No template matches a keyword | The alert fires only when the word appears as a variable value |
| A field condition | It depends on the expanded event carrying the field, from its own extraction rules, an XML path or the field replay |

A PASSTHROUGH result is flagged when the search names a compact sourcetype or source, or when the indexes it reads hold compact events.

## Strategies

| Strategy | When | Stored | HTTP |
|---|---|---|---|
| NATIVE | The search selects a compact sourcetype or source | The compiled search | 200 |
| PASSTHROUGH | The search does not touch compact data | The search unchanged | 200 |
| RETRYABLE | The template lookup failed | Nothing; the existing alert is kept | 503 |
| REJECTED | The search cannot be parsed or compiled | Nothing | 422 |

## REST endpoint

`/tenx-alert` takes the same actions:

| Request | Result |
|---|---|
| `POST search=... name=... <alert attributes>` | Compiles and saves the alert |
| the same with `confirm=true` | Saves a result flagged for review |
| the same with `app=... owner=...` | Saves the alert in that app for that owner |
| `POST action=recompile` | Recompiles every managed alert |

The search as written is stored on the saved search as `tenx_original_search`.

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

Each word matches as a value in the compact event, or through the templates whose text carries it. After expansion the original terms run again, so the alert returns exactly the events the search returns on the original lines.

`NOT` and field conditions apply after expansion. `payment NOT declined` selects on `payment` alone and then excludes `declined`.

## Time

The alert's time range selects on `_time`, the time in the event's original line. See [Event time on compact events](README.md#event-time-on-compact-events).

## Permissions

`/tenx-alert` requires authentication and makes every Splunk call with the caller's own
session. Alert attributes in the request are passed through to `saved/searches`, so
Splunk accepts only the attributes the caller's role may already set, and the stored
search runs as its owner. The endpoint grants no privilege the caller lacks. Template
hashes are quoted and escaped before they enter the compiled search.
