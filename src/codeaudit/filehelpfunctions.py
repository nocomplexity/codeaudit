"""
License GPLv3 or higher.

(C) 2025 Created by Maikel Mardjan - https://nocomplexity.com/

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program. If not, see <https://www.gnu.org/licenses/>.

Helper functions for files
"""

import ast
import os
import sys
import warnings
from pathlib import Path

# --- Environment Detection ---
IS_PYODIDE = sys.platform == "emscripten" or "pyodide" in sys.modules

# --- Conditional Import ---
if not IS_PYODIDE:
    from fileaudit.python_check import validate_python


def read_in_source_file(file_path):
    # Ensure file_path is a Path object
    file_path = Path(file_path)

    if file_path.is_dir():
        print(
            "Error: The given path is a directory.\nUse 'codeaudit filescan' to security audit Python files in a directory or PyPI package.\nThe 'codeaudit modulescan' command works per file only, not on a directory.\nUse codeaudit -h for help"
        )
        sys.exit(1)

    if file_path.suffix.lower() != ".py":
        print("Error: The given file is not a Python (.py) file.")
        sys.exit(1)

    try:
        with file_path.open("r", encoding="utf-8") as f:
            return f.read()
    except Exception as e:
        print(f"Failed to read file: {e}")
        sys.exit(1)


def collect_python_source_files(directory):
    """
    Collects all Python source files (.py) from a directory, including subdirectories,
    while skipping directories that are hidden (start with '.') or underscore-prefixed,
    or are in a predefined exclusion list.

    Args:
        directory (str): The path to the directory to search.

    Returns:
        list: A list of absolute paths to valid Python source files.
    """
    EXCLUDE_DIRS = {"docs", "docker", "dist", "tests", "test"}
    python_files = []

    for root, dirs, files in os.walk(directory):
        # Filter out unwanted directories
        dirs[:] = [
            d
            for d in dirs
            if not (d.startswith(".") or d.startswith("_") or d in EXCLUDE_DIRS)
        ]

        for file in files:
            if file.endswith(".py") and not file.startswith("."):
                full_path = os.path.join(root, file)
                if os.path.isfile(full_path):
                    python_files.append(os.path.abspath(full_path))
    # check if the found python file can be parsed using the AST - so extra security check to keep SAST scanning highly secure!
    final_file_list = []
    for python_file in python_files:
        if is_ast_parsable(python_file):
            final_file_list.append(python_file)
        else:
            print(
                f"Error: {python_file} will be skipped due to syntax error while parsing into AST."
            )
    return final_file_list


def get_filename_from_path(file_path):
    """
    Extracts the file name (including extension) from a full path string.

    Args:
        file_path (str): The full path to the file.

    Returns:
        str: The file name.
    """
    # return os.path.basename(file_path)
    return Path(file_path).name


def is_ast_parsable(file_path):
    """Check whether a Python source file passes validation.

    Uses ``fileaudit.validate_python`` on CPython, and ``ast.parse`` under
    Pyodide (where ``fileaudit`` and its dependencies are unavailable).
    """
    if IS_PYODIDE:
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                source = f.read()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", category=SyntaxWarning)
                ast.parse(source, filename=str(file_path))
            return True
        except (SyntaxError, UnicodeDecodeError, ValueError) as e:
            print(f"Python parse check failed for file:{file_path}: {e}")
            return False
        except OSError as e:
            print(f"Could not read file:{file_path}: {e}")
            return False
        # # --- Original CPython path ---
    try:
        return bool(validate_python(Path(file_path)))
    except Exception as e:
        print(f"Python security check failed for file:{file_path}: {e}")
        return False


def has_python_files(input_path):
    """
    Check whether a directory contains at least one Python file.

    Args:
        input_path (str | Path): Path to a directory.

    Returns:
        bool: True if the directory contains at least one Python file, False otherwise.
    """
    file_path = Path(input_path)

    if not file_path.is_dir():
        return False

    files_to_check = collect_python_source_files(file_path)
    return len(files_to_check) > 0
