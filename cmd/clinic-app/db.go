package main

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

const defaultClinicDBPath = "data/clinic.db"

// medicalRecordRow represents one encrypted patient visit record stored in SQLite.
// No plaintext patient name, HN, diagnosis, or medication is ever stored in this table.
type medicalRecordRow struct {
	ID           int64  `json:"id"`
	BlindIndex   string `json:"blind_index"`
	EncryptedDEK string `json:"encrypted_dek"`
	Ciphertext   string `json:"ciphertext"`
	CreatedAt    string `json:"created_at"`
}

// medicalCertRow represents one Ed25519-signed medical certificate stored in SQLite.
type medicalCertRow struct {
	ID         int64  `json:"id"`
	CertNo     string `json:"cert_no"`
	BlindIndex string `json:"blind_index"`
	Payload    string `json:"payload"`
	Signature  string `json:"signature"`
	PublicKey  string `json:"public_key"`
	CreatedAt  string `json:"created_at"`
}

// clinicDBStore manages persistent Clinic EMR records and signed medical certificates in SQLite.
type clinicDBStore struct {
	db   *sql.DB
	path string
}

// openClinicDB opens (or creates) the Clinic SQLite database at path and ensures schema exists.
func openClinicDB(path string) (*clinicDBStore, error) {
	if path == "" {
		path = defaultClinicDBPath
	}
	if path != ":memory:" {
		dir := filepath.Dir(path)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, fmt.Errorf("create clinic db directory %s: %w", dir, err)
			}
		}
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open clinic sqlite %s: %w", path, err)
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
CREATE TABLE IF NOT EXISTS medical_records (
	id            INTEGER PRIMARY KEY AUTOINCREMENT,
	blind_index   TEXT NOT NULL,
	encrypted_dek TEXT NOT NULL,
	ciphertext    TEXT NOT NULL,
	created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_medical_records_blind_index
	ON medical_records (blind_index);

CREATE TABLE IF NOT EXISTS medical_certificates (
	id          INTEGER PRIMARY KEY AUTOINCREMENT,
	cert_no     TEXT NOT NULL UNIQUE,
	blind_index TEXT NOT NULL,
	payload     TEXT NOT NULL,
	signature   TEXT NOT NULL,
	public_key  TEXT NOT NULL,
	created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_medical_certificates_blind_index
	ON medical_certificates (blind_index);
`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init clinic schema: %w", err)
	}

	return &clinicDBStore{db: db, path: path}, nil
}

// Path returns the configured SQLite database file path.
func (s *clinicDBStore) Path() string {
	return s.path
}

// Close closes the underlying SQLite database.
func (s *clinicDBStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// InsertRecord stores an encrypted medical record and returns the row and total count.
func (s *clinicDBStore) InsertRecord(blindIndex, encryptedDEK, ciphertext string) (medicalRecordRow, int, error) {
	createdAt := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec(
		`INSERT INTO medical_records (blind_index, encrypted_dek, ciphertext, created_at) VALUES (?, ?, ?, ?)`,
		blindIndex, encryptedDEK, ciphertext, createdAt,
	)
	if err != nil {
		return medicalRecordRow{}, 0, fmt.Errorf("insert medical record: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return medicalRecordRow{}, 0, fmt.Errorf("read medical record id: %w", err)
	}
	total, err := s.countTable("medical_records")
	if err != nil {
		return medicalRecordRow{}, 0, err
	}
	return medicalRecordRow{
		ID:           id,
		BlindIndex:   blindIndex,
		EncryptedDEK: encryptedDEK,
		Ciphertext:   ciphertext,
		CreatedAt:    createdAt,
	}, total, nil
}

// GetRecordByID fetches a single encrypted medical record by primary key.
func (s *clinicDBStore) GetRecordByID(id int64) (medicalRecordRow, bool, error) {
	var r medicalRecordRow
	err := s.db.QueryRow(
		`SELECT id, blind_index, encrypted_dek, ciphertext, created_at FROM medical_records WHERE id = ?`,
		id,
	).Scan(&r.ID, &r.BlindIndex, &r.EncryptedDEK, &r.Ciphertext, &r.CreatedAt)
	if err == sql.ErrNoRows {
		return medicalRecordRow{}, false, nil
	}
	if err != nil {
		return medicalRecordRow{}, false, fmt.Errorf("get medical record %d: %w", id, err)
	}
	return r, true, nil
}

// ListRecords returns all encrypted medical records ordered newest-first.
func (s *clinicDBStore) ListRecords() ([]medicalRecordRow, error) {
	return s.queryRecords(`SELECT id, blind_index, encrypted_dek, ciphertext, created_at FROM medical_records ORDER BY id DESC`)
}

// SearchRecordsByBlindIndex queries encrypted medical records matching blindIndex alongside total count.
func (s *clinicDBStore) SearchRecordsByBlindIndex(blindIndex string) ([]medicalRecordRow, int, error) {
	matches, err := s.queryRecords(
		`SELECT id, blind_index, encrypted_dek, ciphertext, created_at FROM medical_records WHERE blind_index = ? ORDER BY id DESC`,
		blindIndex,
	)
	if err != nil {
		return nil, 0, err
	}
	total, err := s.countTable("medical_records")
	if err != nil {
		return nil, 0, err
	}
	return matches, total, nil
}

func (s *clinicDBStore) queryRecords(query string, args ...any) ([]medicalRecordRow, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("query medical records: %w", err)
	}
	defer rows.Close()

	out := make([]medicalRecordRow, 0)
	for rows.Next() {
		var r medicalRecordRow
		if err := rows.Scan(&r.ID, &r.BlindIndex, &r.EncryptedDEK, &r.Ciphertext, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan medical record: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate medical records: %w", err)
	}
	return out, nil
}

// DeleteRecord deletes a medical record by ID and returns whether it existed and the remaining count.
func (s *clinicDBStore) DeleteRecord(id int64) (bool, int, error) {
	res, err := s.db.Exec(`DELETE FROM medical_records WHERE id = ?`, id)
	if err != nil {
		return false, 0, fmt.Errorf("delete medical record %d: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, 0, fmt.Errorf("rows affected: %w", err)
	}
	total, err := s.countTable("medical_records")
	if err != nil {
		return false, 0, err
	}
	return affected > 0, total, nil
}

// NextCertNo generates a unique sequential certificate number (e.g. MC-2026-0001).
func (s *clinicDBStore) NextCertNo() (string, error) {
	var maxID sql.NullInt64
	if err := s.db.QueryRow(`SELECT MAX(id) FROM medical_certificates`).Scan(&maxID); err != nil {
		return "", fmt.Errorf("read max certificate id: %w", err)
	}
	next := int64(1)
	if maxID.Valid {
		next = maxID.Int64 + 1
	}
	return fmt.Sprintf("MC-%d-%04d", time.Now().UTC().Year(), next), nil
}

// InsertCertificate persists a signed medical certificate and returns it with the total count.
func (s *clinicDBStore) InsertCertificate(certNo, blindIndex, payload, signature, publicKey string) (medicalCertRow, int, error) {
	createdAt := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec(
		`INSERT INTO medical_certificates (cert_no, blind_index, payload, signature, public_key, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		certNo, blindIndex, payload, signature, publicKey, createdAt,
	)
	if err != nil {
		return medicalCertRow{}, 0, fmt.Errorf("insert medical certificate: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return medicalCertRow{}, 0, fmt.Errorf("read certificate id: %w", err)
	}
	total, err := s.countTable("medical_certificates")
	if err != nil {
		return medicalCertRow{}, 0, err
	}
	return medicalCertRow{
		ID:         id,
		CertNo:     certNo,
		BlindIndex: blindIndex,
		Payload:    payload,
		Signature:  signature,
		PublicKey:  publicKey,
		CreatedAt:  createdAt,
	}, total, nil
}

// ListCertificates returns all issued medical certificates ordered newest-first.
func (s *clinicDBStore) ListCertificates() ([]medicalCertRow, error) {
	rows, err := s.db.Query(
		`SELECT id, cert_no, blind_index, payload, signature, public_key, created_at
		 FROM medical_certificates
		 ORDER BY id DESC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list medical certificates: %w", err)
	}
	defer rows.Close()

	out := make([]medicalCertRow, 0)
	for rows.Next() {
		var r medicalCertRow
		if err := rows.Scan(&r.ID, &r.CertNo, &r.BlindIndex, &r.Payload, &r.Signature, &r.PublicKey, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan medical certificate: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate medical certificates: %w", err)
	}
	return out, nil
}

// DeleteCertificate removes an issued certificate by ID and returns whether it existed and remaining count.
func (s *clinicDBStore) DeleteCertificate(id int64) (bool, int, error) {
	res, err := s.db.Exec(`DELETE FROM medical_certificates WHERE id = ?`, id)
	if err != nil {
		return false, 0, fmt.Errorf("delete medical certificate %d: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, 0, fmt.Errorf("rows affected: %w", err)
	}
	total, err := s.countTable("medical_certificates")
	if err != nil {
		return false, 0, err
	}
	return affected > 0, total, nil
}

func (s *clinicDBStore) countTable(table string) (int, error) {
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&total); err != nil {
		return 0, fmt.Errorf("count %s: %w", table, err)
	}
	return total, nil
}
