# SPDX-FileCopyrightText: 2026-present Maikel Mardjan(https://nocomplexity.com/) and all contributors!
# SPDX-License-Identifier: GPL-3.0-or-later

import pytest

from pathlib import Path

from codeaudit.sast_reports import light_filter, total_weaknesses


def test_basic_working():
    """Check if assert, a default when no list is given, is removed"""
    scan_result = {
        "name": "Python_Code_Audit",
        "version": "1.10.0",
        "generated_on": "2026-12-07 15:38",
        "file_security_info": {
            "0": {
                "FileName": "assert.py",
                "FilePath": "/home/maikel/projects/pythondev/codeaudit/tests/benchmarkfiles/validpython/assert.py",
                "Number_Of_Lines": 51,
                "AST_Nodes": 14,
                "Std-Modules": 0,
                "External-Modules": 0,
                "Functions": 1,
                "Classes": 0,
                "Comment_Lines": 12,
                "Complexity_Score": 4,
                "warnings": 0,
                "core_modules": [],
                "imported_modules": [],
                "file_name": "assert.py",
                "sast_result": {
                    32: {
                        "line": 32,
                        "validation": "assert",
                        "severity": "Low",
                        "info": "Assertions are for debugging and development. Assertions can be disabled during runtime. Use in production can introduce vulnerabilities.",
                        "code": "<pre><code class='language-python'>    # If denominator is 0, an AssertionError will be raised with the given message.\n    assert y != 2, &quot;Error: diving is crying!&quot;\n    return x / y</code></pre>",
                    }
                },
            }
        },
    }

    expected_result = {
        "name": "Python_Code_Audit",
        "version": "1.10.0",
        "generated_on": "2026-12-07 15:38",
        "file_security_info": {
            "0": {
                "FileName": "assert.py",
                "FilePath": "/home/maikel/projects/pythondev/codeaudit/tests/benchmarkfiles/validpython/assert.py",
                "Number_Of_Lines": 51,
                "AST_Nodes": 14,
                "Std-Modules": 0,
                "External-Modules": 0,
                "Functions": 1,
                "Classes": 0,
                "Comment_Lines": 12,
                "Complexity_Score": 4,
                "warnings": 0,
                "core_modules": [],
                "imported_modules": [],
                "file_name": "assert.py",
                "sast_result": {},
            }
        },
    }

    result = light_filter(scan_result)

    assert result == expected_result


def test_exception_remove():

    scanresult = {
        "name": "Python_Code_Audit",
        "version": "1.10.0",
        "generated_on": "2026-12-07 16:21",
        "file_security_info": {
            "0": {
                "FileName": "exception.py",
                "FilePath": "/home/maikel/projects/pythondev/codeaudit/tests/validationfiles/exception.py",
                "Number_Of_Lines": 55,
                "AST_Nodes": 31,
                "Std-Modules": 0,
                "External-Modules": 0,
                "Functions": 3,
                "Classes": 0,
                "Comment_Lines": 7,
                "Complexity_Score": 11,
                "warnings": 0,
                "core_modules": [],
                "imported_modules": [],
                "file_name": "exception.py",
                "sast_result": {
                    20: {
                        "line": 20,
                        "validation": "pass",
                        "severity": "Low",
                        "info": "Using `pass` in an `except` block can silently ignore critical security exceptions.",
                        "code": "<pre><code class='language-python'>        result = None  # handle and recover\n    except Exception as exc:  # catches *any* other error\n        # In real code, consider logging exc instead of pass</code></pre>",
                    },
                    38: {
                        "line": 38,
                        "validation": "pass",
                        "severity": "Low",
                        "info": "Using `pass` in an `except` block can silently ignore critical security exceptions.",
                        "code": "<pre><code class='language-python'>        return True\n    except ValueError:\n        # We intentionally don&#x27;t do anything here.</code></pre>",
                    },
                    51: {
                        "line": 51,
                        "validation": "pass",
                        "severity": "Low",
                        "info": "Using `pass` in an `except` block can silently ignore critical security exceptions.",
                        "code": "<pre><code class='language-python'>        return True\n    except ValueError:\n        # We intentionally don&#x27;t do anything here.</code></pre>",
                    },
                    12: {
                        "line": 12,
                        "validation": "continue",
                        "severity": "Low",
                        "info": "Skipping over exceptions can mask critical errors and security risks.",
                        "code": "<pre><code class='language-python'>            do_some_stuff()\n        except Exception:\n            continue</code></pre>",
                    },
                },
            }
        },
    }

    result = light_filter(scanresult)
    count = total_weaknesses(result)

    assert count == 0
