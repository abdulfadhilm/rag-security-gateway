import pytest

from app.database import connect, initialize_database
from app.identity import resolve_principal


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "security_test.db"
    initialize_database(path)
    return str(path)


@pytest.fixture
def principals(db_path):
    with connect(db_path) as connection:
        return {
            principal_id: resolve_principal(
                principal_id,
                connection,
            )
            for principal_id in (
                "alpha_owner",
                "alpha_reader",
                "beta_owner",
                "beta_reader",
            )
        }
