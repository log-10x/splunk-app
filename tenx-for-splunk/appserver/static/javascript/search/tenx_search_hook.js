//# sourceURL=tenx_search_hook.js

/*
 * The dashboard search hook. execute() registers a jQuery prefilter, beside any other the page
 * registers, that sends a jQuery request whose method is POST and whose address ends in
 * /search/jobs or /search/v2/jobs to the app's /tenx-search endpoint, at the same base address.
 * A request whose search calls the `tx` macro is left as it is: /tenx-search creates such a search
 * as typed. Every other request is left as it is.
 */
define(function(require, exports, module) {
	var mvc = require('splunkjs/mvc');

	// Splunk 9 and later create search jobs at /search/v2/jobs; older Splunk Web used /search/jobs.
	var jobPaths = ["/search/v2/jobs", "/search/jobs"];
	var hookPath = "/tenx-search";
	var installed = false;

	// Whether a search calls `tx` outside double quotes (tenx_prefilter_parser.macro_call).
	var callsTx = function(search) {
		var quoted = false;
		for (var i = 0; i < search.length; i++) {
			var c = search.charAt(i);
			if (quoted) {
				if (c === "\\") {
					i++;
				} else if (c === '"') {
					quoted = false;
				}
			} else if (c === '"') {
				quoted = true;
			} else if (search.substr(i, 4) === "`tx`") {
				return true;
			}
		}
		return false;
	};

	// The search of a job request's body, or null when it cannot be read.
	var searchOf = function(data) {
		try {
			if (typeof data === "string") {
				return new URLSearchParams(data).get("search");
			}
			if (data && typeof data.search === "string") {
				return data.search;
			}
		} catch (e) {}
		return null;
	};

	// The address a request goes to: /tenx-search for a search job request, else its own.
	var route = function(type, url, data) {
		if (String(type || "").toUpperCase() !== "POST" || typeof url !== "string") {
			return url;
		}
		for (var i = 0; i < jobPaths.length; i++) {
			var path = jobPaths[i];
			if (url.length >= path.length && url.substring(url.length - path.length) === path) {
				var search = searchOf(data);
				if (search !== null && callsTx(search)) {
					return url;
				}
				return url.substring(0, url.length - path.length) + hookPath;
			}
		}
		return url;
	};

	var execute = function(restartSearchManagers) {
		if (!installed) {
			installed = true;
			$.ajaxPrefilter(function(options) {
				options.url = route(options.type, options.url, options.data);
			});
		}

		if (restartSearchManagers) {
			var components = mvc.Components.getInstances();

			for (var i = 0; i < components.length; i++) {
				var current = components[i];

				// A search manager that started before the prefilter was registered creates its job again through it.
				if (current.moduleId == "splunkjs/mvc/searchmanager") {
					current.startSearch({refresh: true});
				}
			}
		}
	};

	exports.execute = execute;
	exports.route = route;
	exports.callsTx = callsTx;

	return exports;
});
