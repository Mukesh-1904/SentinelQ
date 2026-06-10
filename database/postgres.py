import psycopg2
from psycopg2.extras import RealDictCursor
from config import POSTGRES_DB, POSTGRES_USER, POSTGRES_PASS, POSTGRES_HOST


def get_connection():
    return psycopg2.connect(
        dbname=POSTGRES_DB,
        user=POSTGRES_USER,
        password=POSTGRES_PASS,
        host=POSTGRES_HOST,
        cursor_factory=RealDictCursor,
    )


def init_schema():
    """Create all tables if they do not exist."""
    conn = get_connection()
    cur  = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id          SERIAL PRIMARY KEY,
            username    VARCHAR(100) UNIQUE NOT NULL,
            email       VARCHAR(200) UNIQUE NOT NULL,
            role        VARCHAR(50)  DEFAULT 'analyst',
            created_at  TIMESTAMP    DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS incidents (
            id              SERIAL PRIMARY KEY,
            title           VARCHAR(300) NOT NULL,
            attack_type     VARCHAR(100),
            severity        VARCHAR(20),
            threat_score    FLOAT,
            src_ip          VARCHAR(50),
            dst_ip          VARCHAR(50),
            status          VARCHAR(50)  DEFAULT 'open',
            mongo_alert_id  VARCHAR(100),
            created_at      TIMESTAMP    DEFAULT NOW(),
            updated_at      TIMESTAMP    DEFAULT NOW()
        );

        CREATE TABLE IF NOT EXISTS threat_history (
            id           SERIAL PRIMARY KEY,
            incident_id  INT REFERENCES incidents(id),
            event_time   TIMESTAMP DEFAULT NOW(),
            threat_score FLOAT,
            attack_type  VARCHAR(100),
            src_ip       VARCHAR(50),
            dst_ip       VARCHAR(50),
            proto        VARCHAR(20),
            notes        TEXT
        );

        CREATE TABLE IF NOT EXISTS response_actions (
            id           SERIAL PRIMARY KEY,
            incident_id  INT REFERENCES incidents(id),
            action_type  VARCHAR(100),
            target_host  VARCHAR(100),
            status       VARCHAR(50) DEFAULT 'pending',
            executed_by  VARCHAR(100) DEFAULT 'system',
            executed_at  TIMESTAMP   DEFAULT NOW(),
            result       TEXT
        );
    """)
    conn.commit()
    cur.close()
    conn.close()
    print("[PostgreSQL] Schema initialised.")