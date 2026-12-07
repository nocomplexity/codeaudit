# SPDX-FileCopyrightText: 2026-present Maikel Mardjan(https://nocomplexity.com/) and all contributors!
# SPDX-License-Identifier: GPL-3.0-or-later

# Some generated test for interface validation

import pytest

from pathlib import Path

from codeaudit.sast_reports import light_filter, FILTER_LIST

# ---------------------------------------------------------------------------
# Builders -- pure data, no dependency on implementation details
# ---------------------------------------------------------------------------


def entry(validation, severity="Low", line=1):
    return {
        "line": line,
        "validation": validation,
        "severity": severity,
        "info": f"info for {validation}",
        "code": f"<pre><code>{validation}</code></pre>",
    }


def scan(files):
    """files: {filename: {line_no: entry}} -> full scanresult."""
    return {
        "name": "Python_Code_Audit",
        "package_name": "demo",
        "file_security_info": {
            i: {"FileName": name, "file_name": name, "sast_result": sast}
            for i, (name, sast) in enumerate(files.items())
        },
    }


# ---------------------------------------------------------------------------
# 1. Invalid input -> None
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [None, [], "x", 0, 1.5, (), set(), True])
def test_non_dict_input_returns_none(bad):
    assert light_filter(bad) is None


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"package_name": "x"},
        {"file_security_info": None},
        {"file_security_info": []},
        {"file_security_info": "x"},
        {"file_security_info": {}},
    ],
)
def test_no_valid_file_security_info_returns_none(bad):
    assert light_filter(bad) is None


# ---------------------------------------------------------------------------
# 2. Filtered validations are removed
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("validation", FILTER_LIST)
def test_each_filter_value_is_removed(validation):
    result = light_filter(scan({"f.py": {1: entry(validation)}}))
    assert result["file_security_info"][0]["sast_result"] == {}


def test_all_filter_values_removed_together():
    sast = {i: entry(v) for i, v in enumerate(FILTER_LIST)}
    result = light_filter(scan({"f.py": sast}))
    assert result["file_security_info"][0]["sast_result"] == {}


# ---------------------------------------------------------------------------
# 3. Non-filtered validations are kept verbatim
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "validation",
    [
        "input",
        "os.access",
        "zipfile.ZipFile",
        "gzip.open",
        "subprocess.call",
        "shutil.rmtree",
        "random.randrange",
        "os.chmod",
    ],
)
def test_non_filter_values_are_kept(validation):
    result = light_filter(scan({"f.py": {1: entry(validation)}}))
    assert result["file_security_info"][0]["sast_result"] == {1: entry(validation)}


@pytest.mark.parametrize(
    "near_miss",
    [
        "asserts",
        "passing",
        "continue_",
        "Pass",
        "PASS",
        "assert ",
        " pass",
        "continue!",
    ],
)
def test_substring_and_case_variants_are_not_filtered(near_miss):
    result = light_filter(scan({"f.py": {1: entry(near_miss)}}))
    assert 1 in result["file_security_info"][0]["sast_result"]


# ---------------------------------------------------------------------------
# 4. Removed entry leaves no trace (whole inner dict gone)
# ---------------------------------------------------------------------------


def test_removed_entry_leaves_no_trace():
    sast = {10: entry("pass"), 20: entry("input", severity="High")}
    result = light_filter(scan({"f.py": sast}))
    out = result["file_security_info"][0]["sast_result"]
    assert 10 not in out
    assert 20 in out


def test_no_filtered_validation_survives_anywhere():
    result = light_filter(
        scan(
            {
                "a.py": {1: entry("pass"), 2: entry("assert")},
                "b.py": {3: entry("os.access", severity="High")},
                "c.py": {4: entry("continue")},
            }
        )
    )
    for file_info in result["file_security_info"].values():
        for e in file_info["sast_result"].values():
            assert e["validation"] not in FILTER_LIST


# ---------------------------------------------------------------------------
# 5. Unaffected parts of the scanresult pass through unchanged
# ---------------------------------------------------------------------------


def test_top_level_metadata_preserved():
    src = scan({"f.py": {1: entry("pass")}})
    src["extra"] = {"nested": [1, 2, 3]}
    result = light_filter(src)
    assert result["name"] == src["name"]
    assert result["package_name"] == src["package_name"]
    assert result["extra"] == src["extra"]


def test_file_metadata_preserved():
    src = scan({"f.py": {1: entry("pass")}})
    src["file_security_info"][0]["Number_Of_Lines"] = 123
    result = light_filter(src)
    assert result["file_security_info"][0]["Number_Of_Lines"] == 123
    assert result["file_security_info"][0]["FileName"] == "f.py"


def test_all_file_entries_present_in_output():
    src = scan(
        {
            "a.py": {1: entry("pass")},
            "b.py": {},
            "c.py": {2: entry("input", severity="High")},
        }
    )
    result = light_filter(src)
    assert set(result["file_security_info"]) == set(src["file_security_info"])


def test_empty_sast_result_stays_empty():
    result = light_filter(scan({"empty.py": {}}))
    assert result["file_security_info"][0]["sast_result"] == {}


def test_file_without_sast_result_passes_through():
    src = {
        "file_security_info": {
            0: {"FileName": "none.py", "sast_result": None},
            1: {"FileName": "missing.py"},
        }
    }
    result = light_filter(src)
    assert set(result["file_security_info"]) == {0, 1}


# ---------------------------------------------------------------------------
# 6. Custom filter_list
# ---------------------------------------------------------------------------


def test_custom_filter_list_replaces_default():
    sast = {1: entry("pass"), 2: entry("os.access", severity="High")}
    result = light_filter(scan({"f.py": sast}), filter_list=["os.access"])
    out = result["file_security_info"][0]["sast_result"]
    assert set(out) == {1}  # "pass" kept, "os.access" removed


@pytest.mark.parametrize("container", [[], (), set(), frozenset()])
def test_empty_filter_list_removes_nothing(container):
    sast = {1: entry("pass"), 2: entry("assert"), 3: entry("continue")}
    result = light_filter(scan({"f.py": sast}), filter_list=container)
    assert set(result["file_security_info"][0]["sast_result"]) == {1, 2, 3}


@pytest.mark.parametrize(
    "container", [["pass"], ("pass",), {"pass"}, frozenset({"pass"})]
)
def test_filter_list_accepts_any_iterable(container):
    result = light_filter(scan({"f.py": {1: entry("pass")}}), filter_list=container)
    assert result["file_security_info"][0]["sast_result"] == {}


# ---------------------------------------------------------------------------
# 7. Mixed realistic scenario
# ---------------------------------------------------------------------------


def test_mixed_scanresult_end_to_end():
    src = scan(
        {
            "zip_check.py": {
                536: entry("pass"),
                325: entry("zipfile.ZipFile", severity="High"),
            },
            "tar_check.py": {430: entry("pass")},
            "xml_check.py": {438: entry("gzip.open", severity="Medium")},
            "cli.py": {140: entry("pass")},
            "clean.py": {},
        }
    )
    result = light_filter(src)

    assert set(result["file_security_info"][0]["sast_result"]) == {325}
    assert result["file_security_info"][1]["sast_result"] == {}
    assert set(result["file_security_info"][2]["sast_result"]) == {438}
    assert result["file_security_info"][3]["sast_result"] == {}
    assert result["file_security_info"][4]["sast_result"] == {}
