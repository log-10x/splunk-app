"""
splunklib keeps each option of a search command in the attribute '_' + its name (record in _record, for one), so a
method of that name in a command is replaced by the option's value when the command runs.
"""
import ast
import glob
import os

APP = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'tenx-for-splunk'))


def option_names():
	names = set()
	for path in glob.glob(os.path.join(APP, 'lib', 'splunklib', 'searchcommands', '*.py')):
		for node in ast.walk(ast.parse(open(path, encoding='utf-8').read())):
			if isinstance(node, ast.ClassDef):
				for item in node.body:
					if isinstance(item, ast.Assign) and isinstance(item.value, ast.Call) and \
							getattr(item.value.func, 'id', None) == 'Option':
						names.update(t.id for t in item.targets if isinstance(t, ast.Name))
	return names


def command_methods():
	for path in glob.glob(os.path.join(APP, 'bin', '*.py')):
		text = open(path, encoding='utf-8').read()
		if 'dispatch(' not in text:
			continue
		for node in ast.walk(ast.parse(text)):
			if isinstance(node, ast.ClassDef):
				for item in node.body:
					if isinstance(item, ast.FunctionDef):
						yield os.path.basename(path), item.name


def test_the_sdk_options_are_found():
	assert {'record', 'show_configuration'} <= option_names()


def test_no_command_method_takes_the_name_an_option_is_kept_under():
	kept = set('_' + n for n in option_names())
	assert [(f, m) for f, m in command_methods() if m in kept] == []
