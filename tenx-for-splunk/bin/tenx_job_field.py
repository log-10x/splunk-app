"""
tenxjobfield: what the tx macros read back from the job that runs the search. Not meant to be typed.

tenxprefilter stores the word marks (custom.tenx_wild_marks, custom.tenx_wild_search) and the replay
plan (custom.tenx_replay_plan) on the running job. The subsearches of macros.conf [tenx-wild],
[tenx-wild-planned] and [tenx-replay-plan] run this command, which reads them from that job and
returns one row whose `search` field is what the step needs:

	marks   value="<marks>", or value="-" when none are stored
	words   the words with each mark in place, or *
	plan    value="<marks>" and the plan's field names, or tenx_ndnoplan for the whole replay

The job is the one named in the subsearch's own name, subsearch_<job>_<epoch>.<n>. Outside such a
subsearch, in a nested_ job, or when the job cannot be read, the row is the one for nothing stored.
"""
import os
import sys

# The app's own folder, wherever Splunk keeps it (etc/apps, or etc/peer-apps on an indexer cluster peer).
apphome = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(apphome, 'bin'))

import tenx_chunked

INFO = tenx_chunked.answer_getinfo() if __name__ == "__main__" else None
if __name__ == "__main__" and INFO is None:
	sys.exit(0)

import http.client
import json
import re
import ssl
import urllib.parse

SUBSEARCH_SID = re.compile(r"^subsearch_(.+)_\d+\.\d+$")
PLAN_FIELDS = re.compile(r"^tenx_nd[A-Za-z0-9_ ]+$")
KINDS = ("marks", "words", "plan")


def parent_sid(sid):
	"""The job a subsearch runs in, from the subsearch's own name, or None."""
	match = SUBSEARCH_SID.match(sid or "")
	if not match or match.group(1).startswith("nested_"):
		return None
	return match.group(1)


def custom_fields(content):
	"""The custom fields of a job's REST entry, by name without the custom. prefix."""
	custom = content.get("custom")
	fields = dict(custom) if isinstance(custom, dict) else {}
	fields.update((k[len("custom."):], v) for k, v in content.items() if k.startswith("custom."))
	return fields


def row(kind, fields):
	"""The row the subsearch returns for `kind`, from the job's custom fields."""
	if kind == "words":
		return {"search": fields.get("tenx_wild_search") or "*"}
	marks = 'value="%s"' % (fields.get("tenx_wild_marks") or "-")
	if kind == "marks":
		return {"search": marks}
	plan = fields.get("tenx_replay_plan") or ""
	return {"search": marks + " " + (plan if PLAN_FIELDS.match(plan) else "tenx_ndnoplan")}


def read_job(splunkd_uri, session_key, sid):
	"""The content of the job's REST entry, read as the searching user."""
	parts = urllib.parse.urlsplit(splunkd_uri)
	if parts.scheme == "https":
		context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
		context.check_hostname = False
		context.verify_mode = ssl.CERT_NONE
		connection = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=30, context=context)
	else:
		connection = http.client.HTTPConnection(parts.hostname, parts.port, timeout=30)
	try:
		connection.request("GET", "%s/services/search/jobs/%s?output_mode=json" % (
			parts.path.rstrip("/"), urllib.parse.quote(sid, safe="")),
			headers={"Authorization": "Splunk " + session_key})
		response = connection.getresponse()
		body = response.read()
	finally:
		connection.close()
	if not 200 <= response.status < 300:
		raise RuntimeError("HTTP %d" % response.status)
	return json.loads(body.decode("utf-8"))["entry"][0]["content"]


class TenxJobFieldCommand(tenx_chunked.GeneratingCommand):

	def generate(self):
		info = self._metadata.searchinfo
		args = list(getattr(info, "args", None) or [])
		kind = args[0] if len(args) == 1 else None
		if kind not in KINDS:
			self.error_exit(ValueError("argument %r" % args), "tenxjobfield takes one of: %s." % ", ".join(KINDS))
		fields = {}
		parent = parent_sid(getattr(info, "sid", None))
		if parent is not None:
			try:
				fields = custom_fields(read_job(info.splunkd_uri, info.session_key, parent))
			except Exception as e:
				self.logger.info("tenxjobfield: the job %s could not be read: %s", parent, e)
		yield row(kind, fields)


if __name__ == "__main__":
	tenx_chunked.run(TenxJobFieldCommand, INFO)
