import urllib3


def test_worker_imports() -> None:
    assert urllib3.__name__ == "urllib3"
