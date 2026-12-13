# Keys the Log10x App adds to saved searches it compiles (the Compile Alert view, the
# /tenx-alert endpoint and the Compile Scheduled Searches pass). See SAVE_TIME_ALERTS.md in the app's repository.
#
[<stanza name>]
tenx_original_search = <string>
* The search as written, before it was compiled for compact events. Recompiling the alert
  starts from this search.

tenx_compiled_search = <string>
* The compiled search the app last wrote into the "search" setting. When the two differ,
  someone edited the alert by hand, and recompiling leaves it unchanged.

tenx_auto_compile = applied|off
* applied: the Compile Scheduled Searches pass compiled this saved search. Recompiling it applies
  a result flagged only for the reasons that pass applies.
* off: the pass leaves this saved search as written. Its restore sets it.

tenx_shipped_search = <string>
* Set by the Compile Scheduled Searches pass: a digest of the search the saved search's app
  ships for it in its default/savedsearches.conf when the pass compiled it, empty when the app
  ships none. When the app ships a different search, Recompile Compiled Alerts compiles the new one.
  The restore keeps it on a search it puts back as the app ships it, and Recompile Compiled
  Alerts then writes a different search of the app as written.

tenx_confirmed_review = <string>
* The review its owner confirmed with "Confirm and save": a digest of the search as written
  and the review reasons of that compile. Recompiling the same search applies a result flagged
  for review only when each of its reasons is listed here.
