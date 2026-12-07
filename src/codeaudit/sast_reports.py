"""
License GPLv3 or higher.

(C) 2025 Created by Maikel Mardjan - https://nocomplexity.com/

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see <https://www.gnu.org/licenses/>.


Public API reporting functions for Python Code Audit aka codeaudit on pypi.org

All reporting functions are created based on the Code Audit JSON format(nested `dict`) that is used when scan results are stored using the `codeaudit.api_interfaces.save_to_json` call!

These API functions are on purpose opinionated for one goal: Keep things simple!
"""

FILTER_LIST = [
    "assert",
    "pass",
    "continue",
]  # These weaknesses are filtered in 'light' mode. Note: This can often be serious weaknesses! See the manual and/or the Python Security Handbook (https://nocomplexity.github.io/pythonsecurity/)


def total_weaknesses(scan_result):
    """Count all individual weaknesses in a scan result.

    Walks through each file's SAST findings and adds up every
    individual weakness found.

    Args:
        scan_result (dict): Scan output with a "file_security_info" key
            mapping file names to their per-file results. Each file's
            "sast_result" maps check names to either a single finding
            or a list of findings.

    Returns:
        int: Total number of individual weaknesses across all files.
    """
    total = 0

    file_security_info = scan_result.get("file_security_info", {})

    for file_info in file_security_info.values():
        sast_result = file_info.get("sast_result", {})

        for finding in sast_result.values():
            if isinstance(finding, list):
                total += len(finding)
            else:
                total += 1

    return total


def light_filter(scanresult, filter_list=FILTER_LIST):
    """Removes SAST findings(weaknesses) from an input list from a scan result.

    Drops every finding (line, validation, severity, info, code) whose
    ``validation`` value appears in ``filter_list``. The input is not
    modified; a new dict with the same structure is returned.

    Args:
        scanresult (dict): Scan result containing a non-empty
            ``file_security_info`` dict, where each value may hold a
            ``sast_result`` dict keyed by line number.
        filter_list (iterable): Validation values to remove.
            Defaults to ``FILTER_LIST``.

    Returns:
        dict: A filtered copy of ``scanresult``, or ``None`` if
        ``scanresult`` is not a dict or has no valid
        ``file_security_info``.

    Note:
        File entries without a valid ``sast_result`` are kept unchanged.
    """
    if not isinstance(scanresult, dict):
        return None

    file_security_info = scanresult.get("file_security_info")
    if not isinstance(file_security_info, dict) or not file_security_info:
        return None  # No valid scanresult

    # Shallow copy of the top-level scanresult.
    cleaned_result = dict(scanresult)
    cleaned_files = {}

    for file_key, file_info in file_security_info.items():
        if not isinstance(file_info, dict):
            continue

        sast_result = file_info.get("sast_result")
        if not isinstance(sast_result, dict) or not sast_result:
            # Nothing to filter; keep the file entry untouched.
            cleaned_files[file_key] = file_info
            continue

        # Drop the whole inner dict (line, validation, severity, info, code)
        # when its "validation" value is in FILTER_LIST.
        # Using explicit code, no dictionary comprehension for maintenance.
        filtered_sast = {}
        for line_no, entry in sast_result.items():
            if isinstance(entry, dict) and entry.get("validation") in filter_list:
                continue  # skip / filter out
            filtered_sast[line_no] = entry

        new_file_info = dict(file_info)
        new_file_info["sast_result"] = filtered_sast
        cleaned_files[file_key] = new_file_info

    cleaned_result["file_security_info"] = cleaned_files
    return cleaned_result
