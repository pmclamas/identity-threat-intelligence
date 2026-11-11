"""List SQLite table columns using a read-only connection."""
import sqlite3
from identity_threat_intelligence.database.database import DATABASE_FILE

def main():
    if not DATABASE_FILE.is_file():
        raise SystemExit(f'Database missing: {DATABASE_FILE}')
    connection = sqlite3.connect(DATABASE_FILE.as_uri() + '?mode=ro', uri=True)
    try:
        tables = connection.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
        for (name,) in tables:
            print(f'\n{name}:')
            for row in connection.execute(f'PRAGMA table_info("{name}")'):
                print(f'  {row[1]} {row[2]}')
    finally:
        connection.close()

if __name__ == '__main__':
    main()
