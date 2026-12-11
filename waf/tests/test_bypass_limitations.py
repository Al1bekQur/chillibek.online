"""Regression tests for the two limitations found by waf/scripts/bypass_report.py.

1. SQLI-001 missed "'||'1'='1" (MySQL treats || as OR, && as AND).
2. TRAV-001 flagged "menu/soups/../salads", a path that never leaves its base.
"""
import pytest

from waf.rules import inspect_values


def detected(value, category):
    return bool(inspect_values([value], {category})[0])


@pytest.mark.parametrize('value', [
    "'||'1'='1",
    "x'||'1'='1",
    "admin' || 'a'='a",
    "' || 1=1 -- ",
    "x' && '1'='1",
    "1' || 'x' LIKE 'x",
    "%27%7C%7C%271%27%3D%271",
])
def test_sql_pipe_and_ampersand_operators_are_detected(value):
    assert detected(value, 'sql_injection')


@pytest.mark.parametrize('value', [
    "Tom || Jerry",
    "salt && pepper",
    "Soup 'Borscht' || salad",
    "Order #1' for table 5",
])
def test_sql_operator_rule_keeps_ordinary_text_clean(value):
    assert not detected(value, 'sql_injection')


@pytest.mark.parametrize('value', [
    "menu/soups/../salads",
    "menu/./salads",
    "img/2026/../2025/plov.jpg",
    "a/b/../../c",
    "q=menu/soups/../salads",
])
def test_traversal_that_stays_inside_base_is_allowed(value):
    assert not detected(value, 'path_traversal')


@pytest.mark.parametrize('value', [
    "../../etc/passwd",
    "..",
    "../",
    "menu/../../config.py",
    "a/b/../../../secret",
    "/var/www/../../../etc/hosts",
    "..%2f..%2fapp.py",
    "..\\..\\windows\\win.ini",
    "file=menu/../../x",
    "see ../x",
    "....//....//etc/passwd",
    "menu/../.env",
    "c:/windows/temp",
])
def test_traversal_escaping_base_or_sensitive_targets_are_detected(value):
    assert detected(value, 'path_traversal')
