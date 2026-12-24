"""Ordinary sentences the signature rules used to block, and server paths they missed."""
import pytest

from waf.rules import inspect_values


@pytest.mark.parametrize('value', [
    'Нарисовать?..', 'Без лука, пожалуйста ..', 'Качество отличное, большой выбор ..', 'сей поры?.. не знаю',
    'Extra sauce or something like that', 'We would like to visit and would like a table',
    'https://cdn.example.kz/usr/local/dish.jpg', 'https://example.kz/etc/menu.png', 'menu/soups/../salads', 'и т. д. / etc.',
])
def test_ordinary_text_passes(value):
    assert inspect_values([value])[0] == []


@pytest.mark.parametrize('value', [
    '..', '../x', 'a/../../x', '..\\..\\boot.ini', '/etc/issue', '/var/log/auth.log', '/usr/local/apache2/conf/httpd.conf',
    'file=/etc/httpd.conf', 'file:///etc/hosts', '/0x2e0x2e0x2fboot.ini', '/proc/net/tcp',
])
def test_server_paths_are_detected(value):
    assert 'TRAV-001' in inspect_values([value])[0]


@pytest.mark.parametrize('value', ["' or 'a' like 'a", "' or username like '%a%", '1 or 1 like 1', "x' or name like char(37)"])
def test_sql_like_is_detected(value):
    assert 'SQLI-001' in inspect_values([value])[0]
