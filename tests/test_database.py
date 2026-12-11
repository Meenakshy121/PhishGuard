
import sqlite3

from database.db import save_analysis


def test_save_analysis(tmp_path, monkeypatch):

    test_db = tmp_path / "test_phishguard.db"

    def test_connection():
        connection = sqlite3.connect(test_db)
        connection.row_factory = sqlite3.Row
        return connection

    monkeypatch.setattr(
        "database.db.get_db_connection",
        test_connection
    )

    connection = test_connection()

    connection.execute("""
        CREATE TABLE analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_type TEXT NOT NULL,
            submitted_data TEXT NOT NULL,
            risk_score INTEGER DEFAULT 0,
            risk_level TEXT,
            findings TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()
    connection.close()

    save_analysis(
        analysis_type="URL Analysis",
        submitted_data="https://example.com",
        risk_score=30,
        risk_level="Medium Risk",
        findings=[
            {
                "indicator": "Test indicator",
                "severity": "High"
            }
        ]
    )

    connection = test_connection()

    record = connection.execute(
        "SELECT * FROM analyses"
    ).fetchone()

    connection.close()

    assert record["analysis_type"] == "URL Analysis"
    assert record["submitted_data"] == "https://example.com"
    assert record["risk_score"] == 30
    assert record["risk_level"] == "Medium Risk"
    assert "Test indicator" in record["findings"]


def test_database_uses_parameterized_insert(tmp_path, monkeypatch):

    test_db = tmp_path / "test_phishguard.db"

    def test_connection():
        connection = sqlite3.connect(test_db)
        connection.row_factory = sqlite3.Row
        return connection

    monkeypatch.setattr(
        "database.db.get_db_connection",
        test_connection
    )

    connection = test_connection()

    connection.execute("""
        CREATE TABLE analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analysis_type TEXT NOT NULL,
            submitted_data TEXT NOT NULL,
            risk_score INTEGER DEFAULT 0,
            risk_level TEXT,
            findings TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    connection.commit()
    connection.close()

    save_analysis(
        analysis_type="URL Analysis",
        submitted_data="test'); DROP TABLE analyses; --",
        risk_score=0,
        risk_level="Low Risk",
        findings=[]
    )

    connection = test_connection()

    count = connection.execute(
        "SELECT COUNT(*) FROM analyses"
    ).fetchone()[0]

    connection.close()

    assert count == 1
