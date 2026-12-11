
import sqlite3
import json
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = BASE_DIR / "database" / "phishguard.db"


def get_db_connection():

    connection = sqlite3.connect(
        DB_PATH,
        timeout=10
    )

    connection.row_factory = sqlite3.Row

    return connection


def init_db():

    connection = get_db_connection()

    try:
        schema_path = BASE_DIR / "database" / "schema.sql"

        with open(schema_path, "r", encoding="utf-8") as file:
            connection.executescript(file.read())

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


def save_analysis(
    analysis_type,
    submitted_data,
    risk_score=0,
    risk_level="Not calculated",
    findings=None
):

    connection = get_db_connection()

    try:

        findings_json = json.dumps(findings or {})

        connection.execute(
            """
            INSERT INTO analyses
            (analysis_type, submitted_data, risk_score, risk_level, findings)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                analysis_type,
                submitted_data,
                risk_score,
                risk_level,
                findings_json
            )
        )

        connection.commit()

    except Exception:
        connection.rollback()
        raise

    finally:
        connection.close()


if __name__ == "__main__":

    init_db()

    print("PhishGuard database initialized successfully!")
