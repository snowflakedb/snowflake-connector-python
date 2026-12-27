from __future__ import annotations

import subprocess
import sys
import textwrap

import pytest

pytest.importorskip("pandas")
pytest.importorskip("pyarrow")


def _run_in_fresh_interpreter(code: str) -> None:
    result = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)],
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr


def test_import_connector_does_not_import_pandas_or_pyarrow():
    _run_in_fresh_interpreter(
        """
        import sys

        import snowflake.connector
        import snowflake.connector.cursor
        import snowflake.connector.pandas_tools
        import snowflake.connector.result_batch
        import snowflake.connector.result_set

        assert snowflake.connector.cursor.CAN_USE_ARROW_RESULT_FORMAT
        assert "pandas" not in sys.modules, "importing the connector imported pandas"
        assert "pyarrow" not in sys.modules, "importing the connector imported pyarrow"
        """
    )


def test_pandas_is_imported_on_first_use():
    _run_in_fresh_interpreter(
        """
        import sys

        from snowflake.connector.options import installed_pandas, pandas, pyarrow

        assert installed_pandas
        assert "pandas" not in sys.modules
        # Looking up an attribute imports the real module.
        assert pandas.DataFrame is sys.modules["pandas"].DataFrame
        assert pyarrow.Table is sys.modules["pyarrow"].Table
        assert isinstance(pandas.DataFrame(), pandas.DataFrame)
        """
    )


def test_stand_in_is_not_in_sys_modules():
    # Code that scans sys.modules, like inspect.getmodule, must not trigger the import.
    _run_in_fresh_interpreter(
        """
        import inspect
        import sys

        import snowflake.connector
        from snowflake.connector.options import pandas

        inspect.getmodule(object())
        assert "pandas" not in sys.modules
        assert sys.modules.get("pandas") is None
        """
    )


def test_already_imported_pandas_is_used_directly():
    _run_in_fresh_interpreter(
        """
        import pandas as real_pandas

        from snowflake.connector.options import installed_pandas, pandas

        assert installed_pandas
        assert pandas is real_pandas
        """
    )


def test_missing_pandas_is_reported():
    _run_in_fresh_interpreter(
        """
        import sys

        sys.modules["pandas"] = None  # makes "import pandas" fail

        from snowflake.connector.errors import MissingDependencyError
        from snowflake.connector.options import installed_pandas, pandas

        assert not installed_pandas
        try:
            pandas.DataFrame
        except MissingDependencyError:
            pass
        else:
            raise AssertionError("expected MissingDependencyError")
        """
    )


def test_broken_pandas_is_reported_on_first_use():
    _run_in_fresh_interpreter(
        """
        import sys

        from snowflake.connector.errors import MissingDependencyError
        from snowflake.connector.options import installed_pandas, pandas

        # Installed but not importable, e.g. an incompatible binary build.
        sys.modules["pandas"] = None
        assert installed_pandas
        try:
            pandas.DataFrame
        except MissingDependencyError as e:
            assert isinstance(e.__cause__, ImportError)
        else:
            raise AssertionError("expected MissingDependencyError")
        """
    )
