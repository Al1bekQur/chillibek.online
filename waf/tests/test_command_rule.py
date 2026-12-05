import pytest

from waf.rules import inspect_values


@pytest.mark.parametrize('value', [
    ';echo CHILLIBEK_TEST', '; whoami', '| id', '$(id)', '`id`', '&& cat /etc/hosts',
    '; ping -c 1 127.0.0.1', '; ping example.com', '|| ls -la', '; sleep 5', '; uname -a',
])
def test_command_payload_detected(value):
    assert 'CMD-001' in inspect_values([value], {'command_injection'})[0]


@pytest.mark.parametrize('value', [
    'Tea; id like no sugar', 'Salt & pepper; ping me later', 'Soup; cat is not allowed here',
    'Fish and chips', 'Bread | butter', 'Echo cafe',
])
def test_ordinary_text_not_detected(value):
    assert inspect_values([value], {'command_injection'})[0] == []
