import jinja2


def test_needs_this_exact_jinja2() -> None:
    # Stands in for code that breaks on a newer Jinja2.
    assert jinja2.__version__ == "3.1.2"
