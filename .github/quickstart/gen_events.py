"""Writes N Windows Security events, one XML event per line, to the file named in argv[1]."""
import datetime
import random
import sys

N = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
R = random.Random(7)
NOW = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) - datetime.timedelta(minutes=30)
HOSTS = ['dc01.corp.example', 'fs02.corp.example', 'ws114.corp.example', 'ws201.corp.example']
USERS = ['alice', 'bob', 'carol', 'svc-backup', 'dave', 'erin']
PROCS = ['C:\\Windows\\System32\\cmd.exe', 'C:\\Windows\\System32\\svchost.exe', 'C:\\Program Files\\App\\app.exe']
FILES = ['C:\\Share\\finance\\q4.xlsx', 'C:\\Share\\hr\\plan.docx', 'C:\\Windows\\Temp\\a.tmp', 'D:\\data\\export.csv']


def data(pairs):
	return ''.join("<Data Name='%s'>%s</Data>" % p for p in pairs)


def body(code):
	user = R.choice(USERS)
	sid = 'S-1-5-21-1004336348-1177238915-682003330-%d' % R.randint(1000, 1400)
	logon_id = '0x%x' % R.randint(0x10000, 0xfffff)
	if code == 4624:
		return data([('SubjectUserSid', 'S-1-5-18'), ('SubjectUserName', 'DC01$'), ('SubjectDomainName', 'CORP'),
			('TargetUserSid', sid), ('TargetUserName', user), ('TargetDomainName', 'CORP'), ('TargetLogonId', logon_id),
			('LogonType', R.choice(['2', '3', '10'])), ('LogonProcessName', 'Kerberos'), ('AuthenticationPackageName', 'Kerberos'),
			('WorkstationName', R.choice(HOSTS).split('.')[0].upper()), ('IpAddress', '10.1.%d.%d' % (R.randint(0, 9), R.randint(2, 250))),
			('IpPort', str(R.randint(49152, 65535)))])
	if code == 4625:
		return data([('SubjectUserSid', 'S-1-0-0'), ('TargetUserName', user), ('TargetDomainName', 'CORP'),
			('Status', '0xc000006d'), ('SubStatus', R.choice(['0xc000006a', '0xc0000064'])), ('LogonType', '3'),
			('IpAddress', '10.1.%d.%d' % (R.randint(0, 9), R.randint(2, 250))), ('IpPort', str(R.randint(49152, 65535)))])
	if code == 4688:
		return data([('SubjectUserSid', sid), ('SubjectUserName', user), ('SubjectDomainName', 'CORP'), ('SubjectLogonId', logon_id),
			('NewProcessId', '0x%x' % R.randint(0x400, 0x4fff)), ('NewProcessName', R.choice(PROCS)), ('TokenElevationType', '%%1936'),
			('ProcessId', '0x%x' % R.randint(0x400, 0x4fff))])
	return data([('SubjectUserSid', sid), ('SubjectUserName', user), ('SubjectDomainName', 'CORP'), ('SubjectLogonId', logon_id),
		('ObjectServer', 'Security'), ('ObjectType', 'File'), ('ObjectName', R.choice(FILES)), ('HandleId', '0x%x' % R.randint(0x100, 0xfff)),
		('AccessList', '%%4416'), ('AccessMask', R.choice(['0x1', '0x2', '0x10000'])), ('ProcessId', '0x%x' % R.randint(0x400, 0x4fff)),
		('ProcessName', R.choice(PROCS))])


with open(sys.argv[1], 'w', newline='\n') as out:
	for i in range(N):
		code = R.choices([4663, 4624, 4625, 4688], weights=[50, 25, 10, 15])[0]
		t = NOW + datetime.timedelta(milliseconds=500 * i)
		out.write("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
			"<Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-A5BA-3E3B0328C30D}'/>"
			"<EventID>%d</EventID><Version>0</Version><Level>0</Level><Task>12544</Task><Opcode>0</Opcode>"
			"<Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID>"
			"<Correlation/><Execution ProcessID='%d' ThreadID='%d'/><Channel>Security</Channel><Computer>%s</Computer><Security/>"
			"</System><EventData>%s</EventData></Event>\n" % (code, t.strftime('%Y-%m-%dT%H:%M:%S.%f') + '000Z', 100000 + i,
			R.randint(500, 900), R.randint(1000, 9000), R.choice(HOSTS), body(code)))
