"""
tenxdictwarm: keeps the `tx` prefilter's template answers (tenx_dict_cache) current for the words any role searches.

The prefilter reads and writes tenx_dict_cache as the searching user, and only admin and sc_admin may
read or write it (metadata/default.meta). Their searches use the kept answers, and so does Recompile
Compiled Alerts (tenx_recompile_pass.KeptAnswers); a search by any other role reads every template
record. The "Keep Template Answers" saved search, which ships unscheduled, runs this command on its
schedule once it is scheduled, with the access of the app's scheduled searches:

1. it reads, from _audit, the searches over its own time range that ran `tx` once, and takes the
   pieces of their words as the prefilter does (tenx_prefilter_parser: text_after_macro, Parser,
   lookup_pieces, digit_candidates);
2. it adds them to the record `warm` of tenx_dict_warm, which lists each piece with the time it was
   last searched, and keeps the pieces searched in the last WARM_SECONDS. Only admin and sc_admin read
   that collection, or tenx_dict_cache, which keys each answer by the SHA-256 of its piece
   (tenx_prefilter_parser.cache_key);
3. for those pieces it runs the prefilter's own dictionary read (TenxPrefilterCommand._dictionary):
   a piece with a kept answer reads only the records stored since, and its answer moves forward; a
   piece without one, or whose answer is a day old, reads every record, and the answer is kept.

The answers are computed from the template store by this command; a user's search only chooses which
words are read. Each run reads at most MAX_PIECES pieces, the most recently searched first.
"""
import json
import os
import sys
import time
import urllib.parse

APP_NAME = 'tenx-for-splunk'
apphome = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(apphome, 'bin'))
sys.path.append(os.path.join(apphome, 'lib'))

import tenx_chunked

INFO = tenx_chunked.answer_getinfo() if __name__ == "__main__" else None
if __name__ == "__main__" and INFO is None:
	sys.exit(0)

import tenx_prefilter
import tenx_prefilter_parser as parser

WARM_KEY = "warm"
WARM_PATH = "/servicesNS/nobody/tenx-for-splunk/storage/collections/data/tenx_dict_warm"
WARM_SECONDS = 7 * 86400
MAX_PIECES = 1000
# Pieces per dictionary read: one search answers a batch.
BATCH = 50
# The searches that ran `tx` in the command's time range, one row per distinct text. The backtick is not
# written here, where Splunk would read it as a macro; each text is checked for `tx` in Python.
AUDIT_SEARCH = ('search index=_audit action=search info=granted search=* | where like(search, "%tx%") '
				'| stats max(_time) as t by search | sort 0 - t | head 5000')


def search_pieces(search, text_field=None):
	"""(pieces, needs formats) of the words after `tx` in a search that runs it once; None when the prefilter would not read them."""
	if parser.macro_calls(search) != 1:
		return None
	text = parser.text_after_macro(search)
	if text is None:
		return None
	try:
		tree = parser.Parser(parser.tokenize(text)).parse()
	except parser.Unparsed:
		return None
	# As tenxprefilter: the narrowing setting applies only where it can change the prefilter.
	text_field = text_field if parser.narrowing_matters(tree) else None
	candidates = parser.digit_candidates(tree, text_field)
	return parser.lookup_pieces(tree, text_field=text_field, digits=candidates), bool(candidates)


def read_warm(record):
	"""({piece: last searched}, formats last needed) from the warm record; empty when absent or unreadable."""
	seen = {}
	if not isinstance(record, dict):
		return seen, 0.0
	for item in record.get("seen") or []:
		at, _, piece = str(item).partition(":")
		try:
			seen[piece] = max(seen.get(piece, 0.0), float(at))
		except ValueError:
			continue
	try:
		formats = float(record.get("formats_at") or 0)
	except (TypeError, ValueError):
		formats = 0.0
	return seen, formats


def warm_record(seen, formats_at, now):
	"""The warm record for the pieces searched in the last WARM_SECONDS, at most MAX_PIECES, the latest first."""
	kept = sorted(((at, piece) for piece, at in seen.items() if 0 <= now - at <= WARM_SECONDS and piece), reverse=True)
	return {"_key": WARM_KEY, "seen": ["%d:%s" % (int(at), piece) for at, piece in kept[:MAX_PIECES]],
			"formats_at": int(formats_at)}


def batches(pieces, entries, formats, now, valid_from):
	"""
	[(pieces, formats)] to read: the pieces whose kept answer can be completed in part, then the others, each in
	batches of BATCH, so one piece without a kept answer does not make a batch read every record. The timestamp
	formats go with the first batch.
	"""
	kept = sorted(p for p in pieces if parser.cache_hours(entries, {p}, False, now, valid_from) is not None)
	whole = sorted(set(pieces) - set(kept))
	out = [(set(group[i:i + BATCH]), False) for group in (kept, whole) for i in range(0, len(group), BATCH)]
	if out and formats:
		out[0] = (out[0][0], True)
	return out


class TenxDictWarmCommand(tenx_prefilter.TenxPrefilterCommand):

	def _audit_searches(self):
		info = self._metadata.searchinfo
		result = self._rest(
			"/servicesNS/%s/%s/search/jobs" % (urllib.parse.quote(info.username or "nobody", safe=""), APP_NAME),
			{"search": AUDIT_SEARCH, "exec_mode": "oneshot", "output_mode": "json", "count": "0",
			 "earliest_time": str(info.earliest_time or "-20m"), "latest_time": str(info.latest_time or "now")})
		return [(r.get("search") or "", r.get("t")) for r in result.get("results", [])]

	def _remove_piece_named(self):
		"""Deletes the tenx_dict_cache records keyed by the text of a piece, on a run with no warm record."""
		try:
			keys = [r.get("_key") for r in self._kv(parser.CACHE_PATH + "?output_mode=json&fields=_key") or []
					if isinstance(r, dict)]
			for key in filter(parser.piece_named_key, keys):
				self._rest(parser.CACHE_PATH + "/" + urllib.parse.quote(key, safe=""), answer=False, method="DELETE")
		except Exception as e:
			self.logger.warning("tenxdictwarm: the records keyed by a piece were not all deleted: %s", e)

	def generate(self):
		now = time.time()
		try:
			state = self._rest(parser.STORE_STATE_PATH)
		except Exception:
			state = None
		self.store_state = state if isinstance(state, dict) else None
		valid_from = parser.cache_valid_from(self.store_state)
		row = {"searches": 0, "pieces": 0, "read_in_part": 0, "read_whole": 0, "failed": 0}
		if valid_from is None:
			# No Consume KV record: the prefilter uses no kept answer, so none is kept here.
			row["note"] = "no template store record; nothing kept"
			yield row
			return
		try:
			found = self._kv(WARM_PATH + "/" + WARM_KEY + "?output_mode=json")
		except Exception:
			found = None
		if found is None:
			self._remove_piece_named()
		seen, formats_at = read_warm(found)
		# With field_narrowing = true the prefilter looks up the narrowed values too (_text_field).
		text_field = self._text_field()
		for search, at in self._audit_searches():
			try:
				at = float(at)
			except (TypeError, ValueError):
				at = now
			got = search_pieces(search, text_field)
			if got is None:
				continue
			row["searches"] += 1
			pieces, formats = got
			for piece in pieces:
				seen[piece] = max(seen.get(piece, 0.0), at)
			if formats:
				formats_at = max(formats_at, at)
		record = warm_record(seen, formats_at, now)
		self._kv(WARM_PATH + "/batch_save?output_mode=json", [record])
		pieces = set(item.partition(":")[2] for item in record["seen"])
		row["pieces"] = len(pieces)
		if not pieces:
			yield row
			return
		query = json.dumps({"_key": {"$in": parser.cache_keys(pieces, True)}})
		try:
			entries = dict((r.get("_key"), r) for r in (self._kv(
				parser.CACHE_PATH + "?output_mode=json&query=" + urllib.parse.quote(query, safe="")) or [])
						   if isinstance(r, dict))
		except Exception:
			entries = {}
		formats = 0 <= now - formats_at <= WARM_SECONDS
		for group, with_formats in batches(pieces, entries, formats, now, valid_from):
			part = parser.cache_hours(entries, group, with_formats, now, valid_from) is not None
			try:
				self._dictionary(group, with_formats)
				row["read_in_part" if part else "read_whole"] += len(group)
			except Exception as e:
				self.logger.warning("tenxdictwarm: the template read of %d pieces failed: %s", len(group), e)
				row["failed"] += len(group)
		yield row


if __name__ == "__main__":
	tenx_chunked.run(TenxDictWarmCommand, INFO)
