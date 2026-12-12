package main

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const defaultDBPath = "data/encrypted.db"

// mockDBRow represents one encrypted record persisted in SQLite.
// No plaintext secret or search key is ever stored in this table.
type mockDBRow struct {
	ID           int64  `json:"id"`
	BlindIndex   string `json:"blind_index"`
	EncryptedDEK string `json:"encrypted_dek"`
	Ciphertext   string `json:"ciphertext"`
	CreatedAt    string `json:"created_at"`
}

// encryptedDBStore persists encrypted records and HMAC blind indexes in SQLite.
type encryptedDBStore struct {
	db   *sql.DB
	path string
}

// openEncryptedDB opens (or creates) the SQLite database at path and ensures
// the encrypted_records table and blind_index index exist.
func openEncryptedDB(path string) (*encryptedDBStore, error) {
	if path == "" {
		path = defaultDBPath
	}
	if path != ":memory:" {
		dir := filepath.Dir(path)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create db directory %s: %w", dir, err)
			}
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)

	if path != ":memory:" {
		if _, err := db.Exec(`PRAGMA journal_mode=WAL;`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("enable WAL mode: %w", err)
		}
		if _, err := db.Exec(`PRAGMA busy_timeout=5000;`); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("set busy_timeout: %w", err)
		}
	}

	const schema = `
CREATE TABLE IF NOT EXISTS encrypted_records (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	blind_index   TEXT NOT NULL,
	encrypted_dek TEXT NOT NULL,
	ciphertext    TEXT NOT NULL,
	created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_encrypted_records_blind_index
	ON encrypted_records (blind_index);
`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init schema: %w", err)
	}

	return &encryptedDBStore{db: db, path: path}, nil
}

// Path returns the configured SQLite database file path.
func (s *encryptedDBStore) Path() string {
	return s.path
}

// Close closes the underlying SQLite connection pool.
func (s *encryptedDBStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Insert stores a new encrypted record and returns the persisted row and total count.
func (s *encryptedDBStore) Insert(blindIndex, encryptedDEK, ciphertext string) (mockDBRow, int, error) {
	createdAt := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec(
		`INSERT INTO encrypted_records (blind_index, encrypted_dek, ciphertext, created_at) VALUES (?, ?, ?, ?)`,
		blindIndex, encryptedDEK, ciphertext, createdAt,
	)
	if err != nil {
		return mockDBRow{}, 0, fmt.Errorf("insert encrypted record: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return mockDBRow{}, 0, fmt.Errorf("read inserted id: %w", err)
	}

	total, err := s.countRows()
	if err != nil {
		return mockDBRow{}, 0, err
	}

	return mockDBRow{
		ID:           id,
		BlindIndex:   blindIndex,
		EncryptedDEK: encryptedDEK,
		Ciphertext:   ciphertext,
		CreatedAt:    createdAt,
	}, total, nil
}

// SearchByBlindIndex returns matching rows ordered newest-first alongside the total table count.
func (s *encryptedDBStore) SearchByBlindIndex(blindIndex string) ([]mockDBRow, int, error) {
	rows, err := s.db.Query(
		`SELECT id, blind_index, encrypted_dek, ciphertext, created_at
		 FROM encrypted_records
		 WHERE blind_index = ?
		 ORDER BY id DESC`,
		blindIndex,
	)
	if err != nil {
		return nil, 0, fmt.Errorf("query by blind index: %w", err)
	}
	defer rows.Close()

	matches := make([]mockDBRow, 0)
	for rows.Next() {
		var r mockDBRow
		if err := rows.Scan(&r.ID, &r.BlindIndex, &r.EncryptedDEK, &r.Ciphertext, &r.CreatedAt); err != nil {
			return nil, 0, fmt.Errorf("scan encrypted record: %w", err)
		}
		matches = append(matches, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate encrypted records: %w", err)
	}

	total, err := s.countRows()
	if err != nil {
		return nil, 0, err
	}
	return matches, total, nil
}

// ListAll returns all persisted rows ordered newest-first.
func (s *encryptedDBStore) ListAll() ([]mockDBRow, error) {
	rows, err := s.db.Query(
		`SELECT id, blind_index, encrypted_dek, ciphertext, created_at
		 FROM encrypted_records
		 ORDER BY id DESC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list encrypted records: %w", err)
	}
	defer rows.Close()

	out := make([]mockDBRow, 0)
	for rows.Next() {
		var r mockDBRow
		if err := rows.Scan(&r.ID, &r.BlindIndex, &r.EncryptedDEK, &r.Ciphertext, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan encrypted record: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate encrypted records: %w", err)
	}
	return out, nil
}

// DeleteByID removes a record by primary key and returns whether it existed and the remaining count.
func (s *encryptedDBStore) DeleteByID(id int64) (bool, int, error) {
	res, err := s.db.Exec(`DELETE FROM encrypted_records WHERE id = ?`, id)
	if err != nil {
		return false, 0, fmt.Errorf("delete encrypted record %d: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, 0, fmt.Errorf("rows affected: %w", err)
	}
	total, err := s.countRows()
	if err != nil {
		return false, 0, err
	}
	return affected > 0, total, nil
}

func (s *encryptedDBStore) countRows() (int, error) {
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM encrypted_records`).Scan(&total); err != nil {
		return 0, fmt.Errorf("count encrypted records: %w", err)
	}
	return total, nil
}
