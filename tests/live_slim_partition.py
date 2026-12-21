#!/usr/bin/env python3
"""
Live check of the _indexers package that `slim partition` makes from this app, as the README tells indexers and heavy
forwarders to install it. It packages tenx-for-splunk, runs slim from a Splunk image in a throwaway container, and
reads the _indexers package:
- every transform an index-time class of props.conf names is present with its settings;
- no index-time rule reads a lookup, since the package carries no lookup file.
    python3 tests/live_slim_partition.py [--image splunk/splunk:10.4.3]
Exits non-zero when a check fails.
"""
import argparse
import configparser
import glob
import os
import re
import subprocess
import sys
import tarfile
import tempfile

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))


def conf(folder, name):
	parser = configparser.RawConfigParser(strict=False, interpolation=None)
	parser.optionxform = str
	parser.read(os.path.join(folder, 'default', name))
	return parser


def index_time_rules(props):
	return {n.strip() for s in props.sections() for k in props.options(s)
			if k.startswith(('TRANSFORMS-', 'RULESET-')) for n in props.get(s, k).split(',')}


def partition(image, work):
	with tarfile.open(os.path.join(work, 'tenx-for-splunk.tar.gz'), 'w:gz') as tar:
		tar.add(APP, arcname='tenx-for-splunk', filter=lambda t: None if '/local' in t.name or '__pycache__' in t.name else t)
	os.chmod(work, 0o777)
	# The image fills $SPLUNK_HOME/etc when Splunk first starts; slim needs it, not a running Splunk.
	subprocess.run(['docker', 'run', '--rm', '-m', '512m', '-u', 'root', '-v', work + ':/work', '--entrypoint', 'sh', image, '-c',
		'cp -a /opt/splunk-etc/. /opt/splunk/etc/ && cp /opt/splunk/etc/splunk-launch.conf.default /opt/splunk/etc/splunk-launch.conf'
		' && cd /work && /opt/splunk/bin/slim partition tenx-for-splunk.tar.gz -o out && chmod -R a+rwX out'],
		check=True, timeout=300)
	# The _indexers package holds the app's own package.
	ix = os.path.join(work, 'ix')
	(package,) = glob.glob(os.path.join(work, 'out', '*_indexers.tar.gz'))
	with tarfile.open(package) as tar:
		tar.extractall(ix, filter='data')
	for archive in glob.glob(os.path.join(ix, '**', '*.tar.gz'), recursive=True):
		with tarfile.open(archive) as tar:
			tar.extractall(ix, filter='data')
	(conf_file,) = glob.glob(os.path.join(ix, '**', 'default', 'app.conf'), recursive=True)
	return os.path.dirname(os.path.dirname(conf_file))


def main(argv):
	parser = argparse.ArgumentParser()
	parser.add_argument('--image', default='splunk/splunk:10.4.3')
	args = parser.parse_args(argv)
	with tempfile.TemporaryDirectory() as work:
		ix = partition(args.image, work)
		props, transforms = conf(APP, 'props.conf'), conf(APP, 'transforms.conf')
		ix_transforms = conf(ix, 'transforms.conf')
		failed = 0
		for name in sorted(index_time_rules(props)):
			want, got = dict(transforms.items(name)), dict(ix_transforms.items(name)) if ix_transforms.has_section(name) else {}
			if got != want:
				print('FAIL %s: the _indexers package holds %s of %s' % (name, sorted(got), sorted(want)))
				failed += 1
			if re.search(r'\blookup\(', got.get('INGEST_EVAL', '')):
				print('FAIL %s: reads a lookup, and the _indexers package carries no lookup file' % name)
				failed += 1
		print('%s: %d index-time rules, %d failures' % ('FAIL' if failed else 'PASS', len(index_time_rules(props)), failed))
		return 1 if failed else 0


if __name__ == '__main__':
	sys.exit(main(sys.argv[1:]))
