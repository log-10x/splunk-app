"""
Labelled Windows Security events in classic text (source WinEventLog:Security): the search-time rules give a labelled
event the fields the Windows add-on (12.0.0) gives its raw text.

The events here are made up. Each is written once as raw text and once as the classic profile writes it: each line of
the message as the pair Section.Key, each part cleaned as Splunk cleans an extracted key, in the order of the text. Both
go through this app's REPORT classes and the add-on's extractions that read the text, which are copied below from the
add-on's transforms.conf, with Splunk's own wel-message and wel-col-kv.
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'tools'))

from support import labelled  # noqa: E402

import gen_label_rules as gen  # noqa: E402

CLASSIC = 'source::WinEventLog:Security'

SPLUNK = {
	'wel-message': {'REGEX': r'(?sm)^(?<_pre_msg>.+)\nMessage=(?<Message>.+)$'},
	'wel-eq-kv': {'SOURCE_KEY': '_pre_msg', 'REGEX': r'^([A-Za-z]+)=([^\n]*)$', 'FORMAT': '$1::$2', 'MV_ADD': 'true'},
	'wel-col-kv': {'SOURCE_KEY': 'Message', 'REGEX': r'\n([^:\n\r]+):[ \t]++([^\n]*)', 'FORMAT': '$1::$2', 'MV_ADD': 'true'},
}
ADD_ON = {
	'Caller_Domain_as_src_nt_domain': {'SOURCE_KEY': 'Caller_Domain', 'REGEX': '(?!^-$)(.+)', 'FORMAT': 'src_nt_domain::"$1"'},
	'Client_Domain_as_src_nt_domain': {'SOURCE_KEY': 'Client_Domain', 'REGEX': '(?!^-$)(.+)', 'FORMAT': 'src_nt_domain::"$1"'},
	'Account_Domain_as_src_nt_domain': {'SOURCE_KEY': 'Account_Domain', 'REGEX': '(?!^-$)([^\\n]+)\\n', 'FORMAT': 'src_nt_domain::"$1"'},
	'New_Security_ID_as_src_nt_domain': {'REGEX': r'(?s)(?:Subject|User|Account\sInformation)\s*:.*?Security\sID:[ \t]*(.*?)[\\|\n]',
		'FORMAT': 'src_nt_domain::"$1"'},
	'Subject_Security_ID_as_src': {'REGEX': r'(?s)(?:Subject)\s*:.*?Security\sID:[ \t]*(.*?)[\\|\n]', 'FORMAT': 'src_subject_security_id::"$1"'},
	'subject_fields_extraction': {'REGEX': r'Subject:[\r\n]+(?:\s+Security\sID:(?<Subject_Security_ID>[^\r\n]*)[\r\n]*)?(?:\s+Account\sName:(?<Subject_Account_Name>[^\r\n]*)[\r\n]*)?(?:\s+Account\sDomain:(?<Subject_Account_Domain>[^\r\n]*)[\r\n]*)?(?:\s+Logon\sID:(?<Subject_Logon_ID>[^\r\n]*)[\r\n]*)?'},
	'target_fields_extraction': {'REGEX': r'Target\sAccount:[\r\n]+(?:\s+Security\sID:(?<Target_Security_ID>[^\r\n]*)[\r\n]*)?(?:\s+Account\sName:(?<Target_Account_Name>[^\r\n]*)[\r\n]*)?(?:\s+Account\sDomain:(?<Target_Account_Domain>[^\r\n]*)[\r\n]*)?(?:\s+Old\sAccount\sName:(?<Target_Old_Account_Name>[^\r\n]*)[\r\n]*)?(?:\s+New\sAccount\sName:(?<Target_New_Account_Name>[^\r\n]*)[\r\n]*)?(?:\s+Logon\sID:(?<Target_Logon_ID>[^\r\n]*)[\r\n]*)?'},
	'user_fields_extraction': {'REGEX': r'User:[\r\n]+(?:\s+Security\sID:(?<User_Security_ID>[^\r\n]*)[\r\n]*)?(?:\s+Account\sName:(?<User_Account_Name>[^\r\n]*)[\r\n]*)?(?:\s+Account\sDomain:(?<User_Account_Domain>[^\r\n]*)[\r\n]*)?'},
	'group_fields_extraction': {'REGEX': r'Group:[\r\n]+(?:\s+Security\sID:\s*(?<Group_Security_ID>[^\r\n]*)[\r\n]*)?(?:\s+(Group|Account)\sName:\s*(?<Group_Name>[^\r\n]*)[\r\n]*)?(?:\s+(Group|Account)\sDomain:\s*(?<Group_Domain>[^\r\n]*)[\r\n]*)?'},
	'new_account_fields_extraction': {'REGEX': r'New\sAccount:[\r\n]+(?:\s+Security\sID:(?<New_Account_Security_ID>[^\r\n]*)[\r\n]*)?(?:\s+Account\sName:(?<New_Account_Account_Name>[^\r\n]*)[\r\n]*)?(?:\s+Account\sDomain:(?<New_Account_Domain>[^\r\n]*)[\r\n]*)?'},
	'member_fields_extraction': {'REGEX': r'Member:[\r\n]+(?:\s+Security\sID:(?<Member_Security_ID>[^\r\n]*)[\r\n]*)?(?:\s+Account\sName:(?<Member_Account_Name>[^\r\n]*)[\r\n]*)?'},
	'account_locked_out_fields_extraction': {'REGEX': r'Account\sThat\sWas\sLocked\sOut:[\r\n]+(?:\s+Security\sID:(?<Account_Locked_Out_Security_ID>[^\r\n]*)[\r\n]*)?(?:\s+Account\sName:(?<Account_Locked_Out_Name>[^\r\n]*)[\r\n]*)?'},
	'vendor_privilege_sv_for_windows_security': {'SOURCE_KEY': 'Message', 'REGEX': r'(?s)^\s*(?:Privileges|Assigned):?\s+(.*?)(?:^[^:]+:)', 'FORMAT': 'vendor_privilege::$1'},
	'vendor_privilege_mv_for_windows_security': {'SOURCE_KEY': 'Message', 'REGEX': r'(?s)^\s*(?:Privileges|Assigned):\s+(.*)', 'FORMAT': 'vendor_privilege::$1'},
	'dest_for_windows_security_4798__var2': {'REGEX': r'(?ms)EventCode=4798(?:\n|\r).*User:\s*.*\n\s*Account\sName:\s*.*\n\s*Account\sDomain:\s*(?<dest>[^\n\r]+)'},
	'dest_port_for_windows_security': {'REGEX': r'(?s)Network Information:.*?Destination Port:\s+(?<dest_port>\S+).*?(?:(?:\r*\n){2})'},
	'object_attrs_for_windows_security': {'REGEX': r'(?ms)Rule Name:[^\S\r\n]+(?<object_attrs>[^\r\n]+)\r?$'},
	'process_for_windows_security': {'REGEX': r'(?s)Application Information:.*?Process Name:\s+(?<process>\S+).*?(?:(?:\r*\n){2})'},
	'0process_id_for_windows_security': {'REGEX': r'(?s)Application Information:.*?Process ID:\s+(?<process_id>\S+).*?(?:(?:\r*\n){2})'},
	'process_id_for_windows_security': {'REGEX': r'(?s)Process Information:.*?Process ID:\s+(?<process_id>\S+).*?(?:(?:\r*\n){2})'},
	'app_for_windows_security': {'REGEX': r'(?ms)EventCode=(5156|5157)(?:\n|\r).*Application Name:\s*(?<app>[^\n\r]+)'},
	'dest_for_windows_security': {'REGEX': r'(?ms)EventCode=(5156|5157)(?:\n|\r).*Destination Address:\s*(?<dest>(?<dest_ip>[^\n\r]+))'},
	'src_for_windows_security': {'REGEX': r'(?ms)EventCode=(5156|5157)(?:\n|\r).*Source Address:\s*(?<src>(?<src_ip>[^\n\r]+))'},
	'rule_for_windows_security': {'REGEX': r'(?ms)EventCode=(5156|5157)(?:\n|\r).*Filter Run-Time ID:\s*(?<rule>[^\n\r]+)'},
	'user_for_windows_security': {'REGEX': r'(?ms)EventCode=(5156|5157)(?:\n|\r).*Remote User ID:\s*(?<user>[^\n\r]+)'},
	'msad_action_from_raw1': {'REGEX': r'(?ms).*A computer account was (.*?)[:\.]', 'FORMAT': 'msad_action::"$1"'},
	'msad_action_from_raw2': {'REGEX': r'(?ms).*A user account was (.*?)[:\.]', 'FORMAT': 'msad_action::"$1"'},
	'msad_action_from_raw3': {'REGEX': r'(?ms).*An attempt was made to (.*?)[:\.]', 'FORMAT': 'msad_action::"$1"'},
	'msad_action_from_raw4': {'REGEX': r'(?ms)EventCode=(4781|4912)\s*\n.*Message=(?:.*?)[:\.]', 'FORMAT': 'msad_action::"$1"'},
}
# The add-on's REPORT classes on [source::WinEventLog:Security] that read the text, and Splunk's on WinEventLog sources.
ADD_ON_CLASSES = {
	'REPORT-0MESSAGE': ['wel-message', 'wel-eq-kv', 'wel-col-kv'],
	'REPORT-0vendor_privilege_for_windows_security': ['vendor_privilege_sv_for_windows_security', 'vendor_privilege_mv_for_windows_security'],
	'REPORT-src_nt_domain_for_windows_security': ['Caller_Domain_as_src_nt_domain', 'Client_Domain_as_src_nt_domain',
		'Account_Domain_as_src_nt_domain', 'New_Security_ID_as_src_nt_domain'],
	'REPORT-Subject_Security_ID_as_src': ['Subject_Security_ID_as_src'],
	'REPORT-msad_actions_for_windows_security': ['msad_action_from_raw1', 'msad_action_from_raw2', 'msad_action_from_raw3', 'msad_action_from_raw4'],
	'REPORT-subject_fields': ['subject_fields_extraction'],
	'REPORT-target_fields': ['target_fields_extraction'],
	'REPORT-user_fields': ['user_fields_extraction'],
	'REPORT-group_fields': ['group_fields_extraction'],
	'REPORT-new_account_fields': ['new_account_fields_extraction'],
	'REPORT-member_fields': ['member_fields_extraction'],
	'REPORT-account_locked_out_fields': ['account_locked_out_fields_extraction'],
	'REPORT-0dest_for_windows_security_4798': ['dest_for_windows_security_4798__var2'],
	'REPORT-dest_port_for_windows_security': ['dest_port_for_windows_security'],
	'REPORT-object_attrs_for_windows_security': ['object_attrs_for_windows_security'],
	'REPORT-process_for_windows_security': ['process_for_windows_security'],
	'REPORT-0process_id_for_windows_security': ['0process_id_for_windows_security'],
	'REPORT-process_id_for_windows_security': ['process_id_for_windows_security'],
	'REPORT-app_for_windows_security': ['app_for_windows_security'],
	'REPORT-0dest_for_windows_security': ['dest_for_windows_security'],
	'REPORT-0src_for_windows_security': ['src_for_windows_security'],
	'REPORT-rule_for_windows_security': ['rule_for_windows_security'],
	'REPORT-0user_for_windows_security': ['user_for_windows_security'],
}
HEADER = ('LogName=Security\nSourceName=Microsoft Windows security auditing.\nEventCode={code}\nEventType=0\nType=Information\n'
	'ComputerName=host-1.example.test\nTaskCategory=Example\nOpCode=Info\nRecordNumber=1001\nKeywords=Audit Success\nMessage=')
SUBJECT = 'Subject:\n\tSecurity ID:\t\tEXAMPLE\\admin\n\tAccount Name:\t\tadmin\n\tAccount Domain:\t\tEXAMPLE\n\tLogon ID:\t\t0x3E7'
EVENTS = {
	'4624': 'An account was successfully logged on.\n\n' + SUBJECT.replace('EXAMPLE\\admin', 'NT AUTHORITY\\SYSTEM') + '\n\n'
		'Logon Information:\n\tLogon Type:\t\t3\n\tRestricted Admin Mode:\t-\n\n'
		'New Logon:\n\tSecurity ID:\t\tEXAMPLE\\alice\n\tAccount Name:\t\talice\n\tAccount Domain:\t\tEXAMPLE\n\tLogon ID:\t\t0x1A2B\n\n'
		'Process Information:\n\tProcess ID:\t\t0x2b0\n\tProcess Name:\t\tC:\\Windows\\System32\\lsass.exe\n\n'
		'Network Information:\n\tWorkstation Name:\tWS-1\n\tSource Network Address:\t10.0.0.5\n\tSource Port:\t\t51234\n\n'
		'This event is generated when a logon session is created.',
	'4625': 'An account failed to log on.\n\nSubject:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\t-\n\tAccount Domain:\t\t-\n\t'
		'Logon ID:\t\t0x0\n\nLogon Type:\t\t\t3\n\nAccount For Which Logon Failed:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\tbob\n\t'
		'Account Domain:\t\tEXAMPLE\n\nFailure Information:\n\tFailure Reason:\t\tUnknown user name or bad password.\n\t'
		'Status:\t\t\t0xC000006D\n\tSub Status:\t\t0xC000006A\n\nProcess Information:\n\tCaller Process ID:\t0x0\n\t'
		'Caller Process Name:\t-\n\nNetwork Information:\n\tWorkstation Name:\tWS-2\n\tSource Network Address:\t10.0.0.6\n\t'
		'Source Port:\t\t0\n\nThis event is generated when a logon request fails.',
	'4720': 'A user account was created.\n\n' + SUBJECT + '\n\nNew Account:\n\tSecurity ID:\t\tEXAMPLE\\carol\n\t'
		'Account Name:\t\tcarol\n\tAccount Domain:\t\tEXAMPLE\n\nAttributes:\n\tSAM Account Name:\tcarol\n\tDisplay Name:\t\tCarol\n\n'
		'Additional Information:\n\tPrivileges:\t\t-',
	'4728': 'A member was added to a security-enabled global group.\n\n' + SUBJECT + '\n\nMember:\n\tSecurity ID:\t\tEXAMPLE\\dave\n\t'
		'Account Name:\t\tCN=dave,CN=Users,DC=example,DC=test\n\nGroup:\n\tSecurity ID:\t\tEXAMPLE\\Admins\n\tGroup Name:\t\tAdmins\n\t'
		'Group Domain:\t\tEXAMPLE\n\nAdditional Information:\n\tPrivileges:\t\t-',
	'4740': 'A user account was locked out.\n\n' + SUBJECT + '\n\nAccount That Was Locked Out:\n\tSecurity ID:\t\tEXAMPLE\\erin\n\t'
		'Account Name:\t\terin\n\nAdditional Information:\n\tCaller Computer Name:\tWS-3',
	'4781': 'The name of an account was changed:\n\n' + SUBJECT + '\n\nTarget Account:\n\tSecurity ID:\t\tEXAMPLE\\gina\n\t'
		'Account Domain:\t\tEXAMPLE\n\tOld Account Name:\tgina\n\tNew Account Name:\tgina2\n\nAdditional Information:\n\tPrivileges:\t\t-',
	'4798': "A user's local group membership was enumerated.\n\n" + SUBJECT + '\n\nUser:\n\tSecurity ID:\t\tHOST-1\\frank\n\t'
		'Account Name:\t\tfrank\n\tAccount Domain:\t\tHOST-1\n\nProcess Information:\n\tProcess ID:\t\t0x1f4\n\t'
		'Process Name:\t\tC:\\Windows\\explorer.exe',
	'4658': 'The handle to an object was closed.\n\n' + SUBJECT.replace('Subject:', 'Subject :') + '\n\nObject:\n\t'
		'Object Server:\t\tSecurity\n\tHandle ID:\t\t0x1c28\n\nProcess Information:\n\tProcess ID:\t\t0x12d0\n\t'
		'Process Name:\t\tC:\\Windows\\explorer.exe',
	'4688': 'A new process has been created.\n\nCreator Subject:\n\tSecurity ID:\t\tEXAMPLE\\admin\n\tAccount Name:\t\tadmin\n\t'
		'Account Domain:\t\tEXAMPLE\n\tLogon ID:\t\t0x3E7\n\nTarget Subject:\n\tSecurity ID:\t\tNULL SID\n\tAccount Name:\t\t-\n\t'
		'Account Domain:\t\t-\n\tLogon ID:\t\t0x0\n\nProcess Information:\n\tNew Process ID:\t\t0x1d4\n\t'
		'New Process Name:\tC:\\Windows\\System32\\cmd.exe\n\tToken Elevation Type:\t%%1936\n\tCreator Process ID:\t0x2b0\n\t'
		'Creator Process Name:\tC:\\Windows\\explorer.exe\n\tProcess Command Line:\tcmd /c "set A=1" && whoami\n\n'
		'Token Elevation Type indicates the type of token that was assigned to the new process.',
	'4673': 'A privileged service was called.\n\n' + SUBJECT + '\n\nService:\n\tServer:\tSecurity\n\tService Name:\t-\n\n'
		'Process:\n\tProcess ID:\t0x2b0\n\tProcess Name:\tC:\\Windows\\System32\\lsass.exe\n\n'
		'Service Request Information:\n\tPrivileges:\t\tSeTcbPrivilege',
	'5156': 'The Windows Filtering Platform has permitted a connection.\n\nApplication Information:\n\tProcess ID:\t\t1234\n\t'
		'Application Name:\t\\device\\harddiskvolume2\\windows\\system32\\svchost.exe\n\nNetwork Information:\n\t'
		'Direction:\t\tOutbound\n\tSource Address:\t\t10.0.0.7\n\tSource Port:\t\t50000\n\tDestination Address:\t10.0.0.8\n\t'
		'Destination Port:\t\t53\n\tProtocol:\t\t17\n\nFilter Information:\n\tFilter Run-Time ID:\t70000\n\t'
		'Layer Name:\t\tConnect\n\tLayer Run-Time ID:\t48',
	'4946': 'A change has been made to Windows Firewall exception list. A rule was added.\n\nProfile Changed:\tAll\n\n'
		'Added Rule:\n\tRule ID:\t{11111111-2222-3333-4444-555555555555}\n\tRule Name:\tExample Rule',
}


def clean(part):
	return re.sub(r'^[_0-9]+', '', re.sub(r'[^A-Za-z0-9]', '_', part.strip()))


def raw_text(code):
	return '12/01/2026 10:00:00 AM\n' + HEADER.format(code=code) + EVENTS[code]


def pairs_of(text):
	"""The pairs the classic profile writes for a raw text, in the order of the text."""
	head, message = text.split('\nMessage=', 1)
	pairs = [tuple(line.split('=', 1)) for line in head.split('\n')[1:]]
	lines = message.split('\n')
	pairs.append(('Message', lines[0]))
	section = None
	for line in lines[1:]:
		if not line.strip():
			section = None
		elif line.rstrip().endswith(':') and not line.startswith('\t'):
			section = clean(line.rstrip()[:-1])
		else:
			m = re.match(r'^\t*([^:\t][^:]*):\t+(.*)$', line)
			if m and m.group(2).strip():
				pairs.append(((section + '.' if section and line.startswith('\t') else '') + clean(m.group(1)), m.group(2).strip()))
	return pairs


def labelled_text(code, listed=labelled.LISTED):
	by_name = dict((n, c) for c, n in labelled.codes().items())
	text = labelled.encode('AbCdEfGhIj', [(by_name.get(n, n), v) for n, v in pairs_of(raw_text(code))], '1764583200000', listed)
	assert text is not None
	return text


def classes_and_transforms():
	props, transforms = labelled.conf('props.conf'), labelled.conf('transforms.conf')
	classes = dict(ADD_ON_CLASSES)
	for stanza in ('WinEventLog', CLASSIC):
		for key, value in props.items(stanza):
			if key.startswith('REPORT-'):
				classes[key] = [t.strip() for t in value.split(',')]
	rules = dict(SPLUNK, **ADD_ON)
	for names in classes.values():
		for name in names:
			if name not in rules:
				rules[name] = dict(transforms.items(name))
	return classes, rules


def fields(text):
	classes, rules = classes_and_transforms()
	out = labelled.search_time(classes, rules, text)
	return dict((k, v) for k, v in out.items() if '.' not in k and not k.startswith('_') and k != 'Message')


LISTS = {'no name listed': (), 'default list': labelled.LISTED, 'every name listed': labelled.LISTABLE,
	'some names of a key listed': [n for n in labelled.LISTABLE if n.startswith('Subject.')]}


@pytest.mark.parametrize('listed', LISTS.values(), ids=LISTS)
@pytest.mark.parametrize('code', sorted(EVENTS))
def test_a_labelled_event_has_the_fields_of_its_raw_text(code, listed):
	raw, lab = fields(raw_text(code)), fields(labelled_text(code, listed))
	assert lab == raw


@pytest.mark.parametrize('listed', LISTS.values(), ids=LISTS)
@pytest.mark.parametrize('code', sorted(EVENTS))
def test_a_marked_event_with_its_pairs_indexed_has_the_fields_of_its_raw_text(code, listed):
	marked = labelled.marked(labelled_text(code, listed))
	classes, rules = classes_and_transforms()
	out = labelled.search_time(classes, rules, marked, labelled.IndexedRules().fields(marked))
	assert dict((k, v) for k, v in out.items() if '.' not in k and not k.startswith('_') and k != 'Message') == \
		fields(raw_text(code))


def test_a_key_under_several_sections_is_one_field_in_the_order_of_the_text():
	got = fields(labelled_text('4624'))
	assert got['Account_Name'] == ['admin', 'alice']
	assert got['Security_ID'] == ['NT AUTHORITY\\SYSTEM', 'EXAMPLE\\alice']
	assert got['Logon_ID'] == ['0x3E7', '0x1A2B']


def test_the_failed_account_is_read_from_its_section():
	got = fields(labelled_text('4625'))
	assert got['Account_Name'] == ['-', 'bob']
	assert got['Account_Domain'] == ['-', 'EXAMPLE']


@pytest.mark.parametrize('code, field, value', [
	('4624', 'src_nt_domain', ['EXAMPLE']),
	('4624', 'src_subject_security_id', ['NT AUTHORITY']),
	('4720', 'New_Account_Account_Name', ['carol']),
	('4728', 'Member_Security_ID', ['EXAMPLE\\dave']),
	('4728', 'Group_Name', ['Admins']),
	('4740', 'Account_Locked_Out_Name', ['erin']),
	('4781', 'Target_New_Account_Name', ['gina2']),
	('4798', 'dest', ['HOST-1']),
	('4688', 'process_id', ['0x1d4']),
	('4688', 'Subject_Account_Name', ['admin']),
	('4673', 'vendor_privilege', ['SeTcbPrivilege']),
	('5156', 'dest_port', ['53']),
	('5156', 'dest_ip', ['10.0.0.8']),
	('5156', 'process_id', ['1234']),
	('5156', 'rule', ['70000']),
	('4946', 'object_attrs', ['Example Rule']),
	('4781', 'msad_action', ['4781']),
	('4720', 'msad_action', ['created']),
])
def test_the_field_the_add_on_reads_from_the_text(code, field, value):
	assert fields(labelled_text(code))[field] == value


@pytest.mark.parametrize('code, field', [
	('4798', 'process_id'),
	('4658', 'Subject_Account_Name'),
	('4624', 'vendor_privilege'),
])
def test_no_field_where_the_add_on_reads_none(code, field):
	assert field not in fields(raw_text(code))
	assert field not in fields(labelled_text(code))


def test_the_rules_read_only_labelled_text():
	classes, rules = classes_and_transforms()
	own = dict((k, v) for k, v in classes.items() if 'tenxl' in k)
	assert labelled.search_time(own, rules, raw_text('4624')) == {}


class TestTheClasses:
	def test_the_class_runs_after_the_attached_field_classes_and_before_the_add_ons(self):
		props = labelled.conf('props.conf')
		reports = sorted(k for k in props.options(CLASSIC) if k.startswith('REPORT-'))
		assert reports.index(gen.CLASSIC_CLASS) > reports.index('REPORT-00tenx_src_subject_security_id')
		assert all(gen.CLASSIC_CLASS < c for c in ADD_ON_CLASSES)
		assert 'REPORT-msad_actions_for_windows_security' < gen.CLASSIC_MSAD_CLASS < 'REPORT-msad_attribute_changes_for_windows_security'

	def test_every_classic_name_is_read_under_its_key(self):
		codes = gen.read_codes()
		names = gen.classic_names(codes)
		assert len(names) > 250 and not [n for n in names if n.startswith('kubernetes')]
		transforms = labelled.conf('transforms.conf')
		assert transforms.get(gen.CLASSIC_KEYS_RULE, 'MV_ADD') == 'true'
		keys = re.findall(r'(\w+)::\$\d+', transforms.get(gen.CLASSIC_KEYS_RULE, 'FORMAT'))
		assert set(keys) == set(n.split('.')[1] for n in names)

	def test_tx_clears_every_field_the_classic_rules_give(self):
		macro = labelled.conf('macros.conf').get('tenx-label-clear-all', 'definition')
		transforms = labelled.conf('transforms.conf')
		props = labelled.conf('props.conf')
		rules = [t.strip() for k in (gen.CLASSIC_CLASS, gen.CLASSIC_MSAD_CLASS) for t in props.get(CLASSIC, k).split(',')]
		for rule in rules:
			for name in re.findall(r'(\w+)::', transforms.get(rule, 'FORMAT')):
				assert '"%s"=if(tenx_lc==1, null()' % name in macro, name


def test_tx_clears_label_fields_alike_whether_or_not_a_chunk_holds_an_event_that_keeps_them():
	from support.spl_model import Model, app_macro
	clear = app_macro('tenx-label-clear-all')

	def labelled_event(**fields):
		return dict({'_raw': '{"a":1}', 'tenx_compact_raw': '~(ABCDEFGHIJ! DH|cart'}, **fields)

	alone = [labelled_event(**{'kubernetes.container_name': 'cart', 'EventCode': '4624', 'eventtype': 'x', 'keep_me': '1'})]
	Model().run(clear, alone)
	kept = labelled_event(**{'kubernetes.container_name': 'cart', 'EventCode': '4624', 'tenx_lr': '1'})
	mixed = [labelled_event(**{'kubernetes.container_name': 'cart', 'EventCode': '4624', 'eventtype': 'x', 'keep_me': '1'}), kept]
	Model().run(clear, mixed)
	for event in (alone[0], mixed[0]):
		assert {k: v for k, v in event.items() if not k.startswith('__')} == {
			'_raw': '{"a":1}', 'tenx_compact_raw': '~(ABCDEFGHIJ! DH|cart', 'keep_me': '1'}
	assert mixed[1]['kubernetes.container_name'] == 'cart' and mixed[1]['EventCode'] == '4624'
	assert not [k for e in alone + mixed for k in e if k in ('tenx_lc', 'tenx_lk', 'tenx_lp')]
