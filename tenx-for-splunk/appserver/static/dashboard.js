/*
10x Search Hook for Dashboards
==============================

Splunk loads a 'dashboard.js' file in an app's appserver/static folder on every classic (Simple
XML) dashboard of that app; Dashboard Studio dashboards do not load it. On each such dashboard of
this app, except Overview and Health, it runs the search hook (javascript/search/tenx_search_hook.js):

- a jQuery POST whose address ends in /search/jobs or /search/v2/jobs goes to the app's
  /tenx-search endpoint, unless its search calls the `tx` macro;
- /tenx-search (bin/tenx_search_handler.py) creates the job as the user, with the search rewritten
  for compact events where it names a compact sourcetype or source, and refuses a search it cannot
  read with certainty (README, Classic dashboards);
- the page's search managers start again, so a search started before the hook goes the same way.

Panels in other apps write the `tx` macro in their SPL. A copy of this file in another app routes
every classic panel search of that app through /tenx-search, panels over raw events included.

The app's own Overview and Health pages are left out on purpose: their panels read the
compact form, counting events and templates and measuring compact bytes, and expand
explicitly where they need the original line. Routed through the rewrite, every event
would be expanded first, the compact sizes would be measured on expanded lines, and the
template fields those panels group by would be dropped.
*/
require([
	"/static/app/tenx-for-splunk/javascript/search/tenx_search_hook.js",
	"splunkjs/mvc/simplexml/ready!"
], function(
	TenxSearchHook
) {
	// Passing 'true' here makes sure that any search managers that already started
	// working before this got executed will restart their search, making sure we
	// capture it and route to our endpoint.
	//
	// See tenx_search_hook.js for more info.
	//
	var compactFormViews = ["tenx_overview", "tenx_health"];
	var view = window.location.pathname.replace(/\/+$/, "").split("/").pop();

	if (compactFormViews.indexOf(view) !== -1) {
		return;
	}

	TenxSearchHook.execute(true);
});
