import fastapi
import starlette


def test_imports() -> None:
    assert fastapi.__name__ == "fastapi"
    assert starlette.__name__ == "starlette"
