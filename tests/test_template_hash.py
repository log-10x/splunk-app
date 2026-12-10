"""
The template hash Consume KV checks a template record against: the engine's hash of the template
text. The vectors are template records the Receiver (log10x/edge-10x:1.1.183) wrote: an empty
template, one character, the 16, 32 and 64 byte boundaries of the hash, multi-byte characters, a
line break, a hash that ends in a space, and a Windows Security XML template.
"""

import tenx_template_hash as th

VECTORS = [
	("-8Ggi@{VJDS", "}"),
	("-J}UrlyaKD8", ""),
	("2ox3ZV+/iF", " ✓ Starting..."),
	("DM VqM/4U0", "  metadata: [Metadata]"),
	("-6YN@HhZf{r", "   ▲ Next.js $.$.$"),
	("-HwzC/BD[O{", "   - Local:        http:////frontend-$-$:$"),
	(";qIhd9pS7;", "info: cart.cartstore.ValkeyCartStore[$]\n      AddItemAsync called with userId=$-$-$-$-$, productId=L9ECAV7KIM, quantity=$"),
	("&$18^Az03e", "info: cart.cartstore.ValkeyCartStore[$]\n      GetCartAsync called with userId=$-$-$-$-$"),
	(">6ztNL5RNE", "{\"stream\":\"stdout\",\"log\":\"$(yyyy-MM-dd HH:mm:ss).$ +$ $-stdout: {\\\"message\\\":\\\"🪵 Logging to: //var//log//$//$.log\\\"}\",\"docker\":{\"container_id\":\"$\"},\"kubernetes\":{\"container_name\":\"fluentd-$\",\"namespace_name\":\"default\",\"pod_name\":\"$-fluentd-$-$\",\"container_image\":\"ghcr.io//log-$//fluentd-$:$.$.$-jit\",\"container_image_id\":\"ghcr.io//log-$//fluentd-$@sha256:$\",\"pod_id\":\"$-$-$-$-$\",\"pod_ip\":\"$.$.$.$\",\"host\":\"ip$$$$.ec2.internal\",\"labels\":{\"app.kubernetes.io//instance\":\"$\",\"app.kubernetes.io//name\":\"fluentd-$\",\"controller-revision-hash\":\"$\",\"pod-template-generation\":\"$\"}},\"$_tag\":\"kubernetes.var.log.containers.$-fluentd-$-$_default_fluentd-$-$.log\"}"),
	("J6!2KEk!j ", "{\"stream\":\"stderr\",\"log\":\"go.opentelemetry.io//collector//processor//batchprocessor.(*shard[...]).startLoop\",\"docker\":{\"container_id\":\"$\"},\"kubernetes\":{\"container_name\":\"opentelemetry-collector\",\"namespace_name\":\"default\",\"pod_name\":\"otel-collector-$-$\",\"container_image\":\"docker.io//otel//opentelemetry-collector-contrib:$.$.$\",\"container_image_id\":\"docker.io//otel//opentelemetry-collector-contrib@sha256:$\",\"pod_id\":\"$-$-$-$-$\",\"pod_ip\":\"$.$.$.$\",\"host\":\"ip$$$$.ec2.internal\",\"labels\":{\"app.kubernetes.io//instance\":\"otel\",\"app.kubernetes.io//name\":\"opentelemetry-collector\",\"component\":\"standalone-collector\",\"pod-template-hash\":\"$\"}},\"$_tag\":\"kubernetes.var.log.containers.otel-collector-$-$_default_opentelemetry-collector-$.log\"}"),
	("NGZw^he#>2", "<Event xmlns='http:////schemas.microsoft.com//win//$//$//events//event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{$$$-$-$}'//><EventID>$<//EventID><Version>$<//Version><Level>$<//Level><Task>$<//Task><Opcode>$<//Opcode><Keywords>$<//Keywords><TimeCreated SystemTime='$(yyyy-MM-dd'T'HH:mm:ss.SSSSSSSSS'Z')'//><EventRecordID>$<//EventRecordID><Correlation//><Execution ProcessID='$' ThreadID='$'//><Channel>Security<//Channel><Computer>win-dc-$$$.$.local<//Computer><Security//><//System><EventData><Data Name='SubjectUserSid'>NULL SID<//Data><Data Name='SubjectUserName'>-<//Data><Data Name='SubjectDomainName'>-<//Data><Data Name='SubjectLogonId'>$<//Data><Data Name='TargetUserSid'>NT AUTHORITY\\SYSTEM<//Data><Data Name='TargetUserName'>WIN-DC-$/$<//Data><Data Name='TargetDomainName'>$.LOCAL<//Data><Data Name='TargetLogonId'>$<//Data><Data Name='LogonType'>$<//Data><Data Name='LogonProcessName'>Kerberos<//Data><Data Name='AuthenticationPackageName'>Kerberos<//Data><Data Name='WorkstationName'>-<//Data><Data Name='LogonGuid'>{$-$$-$-$}<//Data><Data Name='TransmittedServices'>-<//Data><Data Name='LmPackageName'>-<//Data><Data Name='KeyLength'>$<//Data><Data Name='ProcessId'>$<//Data><Data Name='ProcessName'>-<//Data><Data Name='IpAddress'>$.$.$.$<//Data><Data Name='IpPort'>$<//Data><Data Name='ImpersonationLevel'>%%$<//Data><Data Name='RestrictedAdminMode'>-<//Data><Data Name='TargetOutboundUserName'>-<//Data><Data Name='TargetOutboundDomainName'>-<//Data><Data Name='VirtualAccount'>%%$<//Data><Data Name='TargetLinkedLogonId'>$<//Data><Data Name='ElevatedToken'>%%$<//Data><//EventData><//Event>\n"),
]


def test_every_vector_gives_the_hash_the_receiver_wrote():
	for record_hash, text in VECTORS:
		assert th.template_hash(text) == record_hash, text[:60]


def test_a_record_matches_its_own_text_only():
	for record_hash, text in VECTORS:
		assert th.matches(record_hash, text)
		assert not th.matches(record_hash, text + ' ')
		assert not th.matches(record_hash, text[:-1] if text else 'x')


def test_a_hash_is_compared_without_surrounding_white_space():
	record_hash, text = next(v for v in VECTORS if v[0].endswith(' '))
	assert th.matches(record_hash.strip(), text)


def test_a_missing_hash_or_text_does_not_match():
	assert not th.matches(None, 'x')
	assert not th.matches('-J}UrlyaKD8', None)


def test_the_encoding_is_the_engines_base_84():
	assert th.encode(0) == ' '
	assert th.encode(84) == '! '
	assert th.encode((1 << 64) - 1) == '-!'
	assert th.encode(th.farmhash_na(b'')) == '-J}UrlyaKD8'
