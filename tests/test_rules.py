from security_analyzer.analyzer import analyze_source


def rule_ids(source: str) -> list[str]:
    return [finding.rule_id for finding in analyze_source(source, "test.py").findings]


def test_hardcoded_secret_is_detected_and_masked():
    result = analyze_source('API_KEY = "sk_test_123456789"\n', "secrets.py")
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.rule_id == "PY-SEC-001"
    assert "sk_test_123456789" not in finding.evidence
    assert "[REDACTED]" in finding.evidence


def test_environment_variable_secret_is_not_flagged():
    source = "import os\nAPI_KEY = os.getenv('API_KEY')\n"
    assert "PY-SEC-001" not in rule_ids(source)


def test_eval_is_detected_but_literal_eval_is_not():
    source = "result = eval(user_input)\nother = ast.literal_eval(text)\n"
    assert rule_ids(source).count("PY-SEC-002") == 1


def test_shell_true_is_detected():
    source = "import subprocess\nsubprocess.run(command, shell=True)\n"
    assert "PY-SEC-003" in rule_ids(source)


def test_safe_subprocess_arguments_are_not_flagged():
    source = "import subprocess\nsubprocess.run(['ls', '-l'], shell=False)\n"
    assert "PY-SEC-003" not in rule_ids(source)


def test_pickle_loads_is_detected():
    source = "import pickle\ndata = pickle.loads(payload)\n"
    assert "PY-SEC-004" in rule_ids(source)


def test_dynamic_sql_variable_is_detected_at_execute():
    source = (
        "query = f\"SELECT * FROM users WHERE name = '{username}'\"\n"
        "cursor.execute(query)\n"
    )
    assert "PY-SEC-005" in rule_ids(source)


def test_parameterized_sql_is_not_flagged():
    source = "cursor.execute('SELECT * FROM users WHERE name = ?', (username,))\n"
    assert "PY-SEC-005" not in rule_ids(source)


def test_broad_empty_exception_is_detected():
    source = "try:\n    work()\nexcept Exception:\n    pass\n"
    assert "PY-QUAL-001" in rule_ids(source)


def test_specific_exception_is_not_flagged():
    source = "try:\n    work()\nexcept ValueError as error:\n    log(error)\n"
    assert "PY-QUAL-001" not in rule_ids(source)


def test_prefixed_secret_variable_is_detected_and_redacted():
    secret = "super-secret-value-should-not-leak"
    result = analyze_source(f'MY_API_KEY = "{secret}"\n', "secrets.py", include_bandit=False)
    assert result.findings[0].rule_id == "PY-SEC-001"
    assert secret not in result.findings[0].evidence
    assert "[REDACTED]" in result.findings[0].evidence


def test_secret_attribute_assignment_is_detected_and_redacted():
    secret = "private-attribute-secret"
    result = analyze_source(f'settings.api_key = "{secret}"\n', "settings.py", include_bandit=False)
    assert "PY-SEC-001" in [item.rule_id for item in result.findings]
    assert all(secret not in item.evidence for item in result.findings)


def test_secret_dictionary_value_is_detected_and_redacted():
    secret = "dictionary-password-value"
    result = analyze_source(f'config = {{"database_password": "{secret}"}}\n', "config.py", include_bandit=False)
    assert "PY-SEC-001" in [item.rule_id for item in result.findings]
    assert all(secret not in item.evidence for item in result.findings)
    assert "[REDACTED]" in result.findings[0].evidence


def test_secret_keyword_argument_is_detected_and_redacted():
    secret = "literal-password-in-call"
    result = analyze_source(f'connect(password="{secret}")\n', "connect.py", include_bandit=False)
    assert "PY-SEC-001" in [item.rule_id for item in result.findings]
    assert all(secret not in item.evidence for item in result.findings)


def test_eval_import_alias_is_detected():
    source = "from builtins import eval as evaluate\nresult = evaluate(user_input)\n"
    assert "PY-SEC-002" in rule_ids(source)


def test_subprocess_module_alias_is_detected():
    source = "import subprocess as sp\nsp.run(command, shell=True)\n"
    assert "PY-SEC-003" in rule_ids(source)


def test_pickle_function_alias_is_detected():
    source = "from pickle import loads as restore\nvalue = restore(payload)\n"
    assert "PY-SEC-004" in rule_ids(source)


def test_sql_percent_formatting_is_detected():
    source = 'query = "SELECT * FROM users WHERE id = %s" % user_id\ncursor.execute(query)\n'
    assert "PY-SEC-005" in rule_ids(source)


def test_sql_str_format_is_detected():
    source = 'query = "SELECT * FROM users WHERE id = {}".format(user_id)\ncursor.execute(query)\n'
    assert "PY-SEC-005" in rule_ids(source)


def test_unsafe_yaml_load_is_detected():
    source = "import yaml\nconfig = yaml.load(untrusted_yaml)\n"
    assert "PY-SEC-006" in rule_ids(source)


def test_safe_yaml_loader_is_not_flagged():
    source = "import yaml\nconfig = yaml.load(untrusted_yaml, Loader=yaml.SafeLoader)\n"
    assert "PY-SEC-006" not in rule_ids(source)


def test_yaml_module_alias_is_detected():
    source = "import yaml as y\nconfig = y.unsafe_load(untrusted_yaml)\n"
    assert "PY-SEC-006" in rule_ids(source)


def test_weak_hash_is_detected_but_sha256_is_not():
    source = "import hashlib\nweak = hashlib.md5(data)\nstrong = hashlib.sha256(data)\n"
    assert rule_ids(source).count("PY-SEC-007") == 1


def test_requests_tls_verification_disabled_is_detected():
    source = "import requests as client\nclient.get(url, verify=False)\n"
    assert "PY-SEC-008" in rule_ids(source)


def test_default_tls_verification_is_not_flagged():
    source = "import requests\nrequests.get(url, timeout=5)\n"
    assert "PY-SEC-008" not in rule_ids(source)


def test_triple_quoted_secret_evidence_is_redacted():
    secret = "multi-line-secret-value"
    source = f'API_KEY = """{secret}"""\n'
    result = analyze_source(source, "triple_secret.py", include_bandit=False)
    assert "PY-SEC-001" in [item.rule_id for item in result.findings]
    assert all(secret not in item.evidence for item in result.findings)


def test_open_multiline_secret_evidence_is_redacted():
    secret = "first-line-secret-fragment"
    source = f'API_KEY = """{secret}\nsecond line\n"""\n'
    result = analyze_source(source, "multiline_secret.py", include_bandit=False)
    assert "PY-SEC-001" in [item.rule_id for item in result.findings]
    assert all(secret not in item.evidence for item in result.findings)


def test_os_system_import_alias_is_detected():
    source = "from os import system as run_shell\nrun_shell(command)\n"
    assert "PY-SEC-003" in rule_ids(source)


def test_subprocess_function_import_alias_is_detected():
    source = "from subprocess import run as run_command\nrun_command(command, shell=True)\n"
    assert "PY-SEC-003" in rule_ids(source)
