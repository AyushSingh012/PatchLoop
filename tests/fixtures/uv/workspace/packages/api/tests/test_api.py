import requests


def test_api_imports() -> None:
    assert requests.__name__ == "requests"
