package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"hardware-kms/internal/api"
	"hardware-kms/internal/crypto"
	"hardware-kms/internal/gpio"
)

func TestEncryptedDBPersistence(t *testing.T) {
	dbFile := filepath.Join(t.TempDir(), "data", "encrypted.db")

	store, err := openEncryptedDB(dbFile)
	if err != nil {
		t.Fatalf("openEncryptedDB: %v", err)
	}

	r1, total, err := store.Insert("idx-111", "dek-1", "cipher-1")
	if err != nil {
		t.Fatalf("Insert 1: %v", err)
	}
	if r1.ID != 1 || total != 1 || r1.CreatedAt == "" {
		t.Fatalf("unexpected row 1: %+v total=%d", r1, total)
	}

	r2, total, err := store.Insert("idx-222", "dek-2", "cipher-2")
	if err != nil {
		t.Fatalf("Insert 2: %v", err)
	}
	if r2.ID != 2 || total != 2 {
		t.Fatalf("unexpected row 2: %+v total=%d", r2, total)
	}

	matches, total, err := store.SearchByBlindIndex("idx-111")
	if err != nil {
		t.Fatalf("SearchByBlindIndex: %v", err)
	}
	if total != 2 || len(matches) != 1 || matches[0].Ciphertext != "cipher-1" {
		t.Fatalf("unexpected search result: matches=%+v total=%d", matches, total)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Re-open the same SQLite file to verify persistence across restarts.
	reopened, err := openEncryptedDB(dbFile)
	if err != nil {
		t.Fatalf("reopen openEncryptedDB: %v", err)
	}
	defer reopened.Close()

	all, err := reopened.ListAll()
	if err != nil {
		t.Fatalf("ListAll after reopen: %v", err)
	}
	if len(all) != 2 || all[0].ID != 2 || all[1].ID != 1 {
		t.Fatalf("unexpected rows after reopen: %+v", all)
	}

	matches, total, err = reopened.SearchByBlindIndex("idx-222")
	if err != nil {
		t.Fatalf("SearchByBlindIndex after reopen: %v", err)
	}
	if total != 2 || len(matches) != 1 || matches[0].ID != 2 {
		t.Fatalf("unexpected search after reopen: matches=%+v total=%d", matches, total)
	}

	deleted, remaining, err := reopened.DeleteByID(r1.ID)
	if err != nil {
		t.Fatalf("DeleteByID: %v", err)
	}
	if !deleted || remaining != 1 {
		t.Fatalf("expected deleted=true remaining=1, got deleted=%v remaining=%d", deleted, remaining)
	}

	all, err = reopened.ListAll()
	if err != nil {
		t.Fatalf("ListAll after delete: %v", err)
	}
	if len(all) != 1 || all[0].ID != r2.ID {
		t.Fatalf("unexpected rows after delete: %+v", all)
	}
}

func TestWebUISQLiteDBEndpoints(t *testing.T) {
	masterKey := make([]byte, crypto.MasterKeySize)
	if _, err := io.ReadFull(rand.Reader, masterKey); err != nil {
		t.Fatalf("rand: %v", err)
	}
	shares, err := crypto.SplitMasterKey(masterKey)
	if err != nil {
		t.Fatalf("SplitMasterKey: %v", err)
	}

	eng := crypto.NewEngine(crypto.KeyCommitment(masterKey))
	if err := eng.Unseal(context.Background(), [][]byte{shares[0], shares[1]}); err != nil {
		t.Fatalf("Unseal: %v", err)
	}

	gate := gpio.NewMockHardwareGate(bytes.NewBuffer(nil), io.Discard)
	defer gate.Close()

	kmsAPI := api.NewServer(eng, gate, nil)
	kmsTS := httptest.NewServer(kmsAPI.Handler())
	defer func() {
		kmsAPI.Close()
		kmsTS.Close()
	}()

	dbFile := filepath.Join(t.TempDir(), "encrypted.db")
	store, err := openEncryptedDB(dbFile)
	if err != nil {
		t.Fatalf("openEncryptedDB: %v", err)
	}
	defer store.Close()

	webTS := httptest.NewServer(newWebHandlerWithDB(kmsTS.Client(), kmsTS.URL, store))
	defer webTS.Close()

	secretNote := "Somchai Secret Balance 50000"
	idNumber := "1100200300401"

	// 1. Save encrypted record into SQLite via /api/db-save.
	saveBody, _ := json.Marshal(map[string]string{
		"id_number":   idNumber,
		"secret_note": secretNote,
	})
	saveResp, err := http.Post(webTS.URL+"/api/db-save", "application/json", bytes.NewReader(saveBody))
	if err != nil {
		t.Fatalf("POST /api/db-save: %v", err)
	}
	defer saveResp.Body.Close()
	if saveResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(saveResp.Body)
		t.Fatalf("POST /api/db-save status=%d body=%s", saveResp.StatusCode, raw)
	}
	var saveOut struct {
		Row       mockDBRow `json:"row"`
		TotalRows int       `json:"total_rows"`
	}
	if err := json.NewDecoder(saveResp.Body).Decode(&saveOut); err != nil {
		t.Fatalf("decode save response: %v", err)
	}
	if saveOut.Row.ID != 1 || saveOut.TotalRows != 1 {
		t.Fatalf("unexpected save output: %+v", saveOut)
	}

	// Ensure plaintext secret is never stored in SQLite ciphertext.
	ctBytes, err := base64.StdEncoding.DecodeString(saveOut.Row.Ciphertext)
	if err != nil {
		t.Fatalf("decode ciphertext: %v", err)
	}
	if strings.Contains(saveOut.Row.Ciphertext, secretNote) || bytes.Contains(ctBytes, []byte(secretNote)) {
		t.Fatalf("ciphertext leaked plaintext secret")
	}

	// 2. Check topology endpoint GET /api/info.
	infoResp, err := http.Get(webTS.URL + "/api/info")
	if err != nil {
		t.Fatalf("GET /api/info: %v", err)
	}
	defer infoResp.Body.Close()
	if infoResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/info status=%d", infoResp.StatusCode)
	}
	var infoOut struct {
		AppHost   string `json:"app_host"`
		AppOS     string `json:"app_os"`
		KMSTarget string `json:"kms_target"`
		DBPath    string `json:"db_path"`
		SplitMode bool   `json:"split_mode"`
	}
	if err := json.NewDecoder(infoResp.Body).Decode(&infoOut); err != nil {
		t.Fatalf("decode info response: %v", err)
	}
	if infoOut.AppHost == "" || infoOut.AppOS == "" || infoOut.KMSTarget != kmsTS.URL || infoOut.DBPath != dbFile {
		t.Fatalf("unexpected info output: %+v", infoOut)
	}

	// 3. List persisted rows via GET /api/db-rows.
	listResp, err := http.Get(webTS.URL + "/api/db-rows")
	if err != nil {
		t.Fatalf("GET /api/db-rows: %v", err)
	}
	defer listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/db-rows status=%d", listResp.StatusCode)
	}
	var listOut struct {
		DBPath    string      `json:"db_path"`
		TotalRows int         `json:"total_rows"`
		Rows      []mockDBRow `json:"rows"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&listOut); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if listOut.DBPath != dbFile || listOut.TotalRows != 1 || len(listOut.Rows) != 1 {
		t.Fatalf("unexpected list output: %+v", listOut)
	}

	// 3. Search by Blind Index via POST /api/db-search.
	searchBody, _ := json.Marshal(map[string]string{"id_number": idNumber})
	searchResp, err := http.Post(webTS.URL+"/api/db-search", "application/json", bytes.NewReader(searchBody))
	if err != nil {
		t.Fatalf("POST /api/db-search: %v", err)
	}
	defer searchResp.Body.Close()
	var searchOut struct {
		Found     bool        `json:"found"`
		TotalRows int         `json:"total_rows"`
		Matches   []mockDBRow `json:"matches"`
	}
	if err := json.NewDecoder(searchResp.Body).Decode(&searchOut); err != nil {
		t.Fatalf("decode search response: %v", err)
	}
	if !searchOut.Found || searchOut.TotalRows != 1 || len(searchOut.Matches) != 1 || searchOut.Matches[0].ID != saveOut.Row.ID {
		t.Fatalf("unexpected search output: %+v", searchOut)
	}

	// 4. Delete row via DELETE /api/db-rows/{id}.
	delReq, _ := http.NewRequest(http.MethodDelete, fmt.Sprintf("%s/api/db-rows/%d", webTS.URL, saveOut.Row.ID), nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE /api/db-rows/%d: %v", saveOut.Row.ID, err)
	}
	defer delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(delResp.Body)
		t.Fatalf("DELETE status=%d body=%s", delResp.StatusCode, raw)
	}

	// 5. Confirm 0 rows remain.
	listResp2, err := http.Get(webTS.URL + "/api/db-rows")
	if err != nil {
		t.Fatalf("GET /api/db-rows (after delete): %v", err)
	}
	defer listResp2.Body.Close()
	var listOut2 struct {
		TotalRows int         `json:"total_rows"`
		Rows      []mockDBRow `json:"rows"`
	}
	if err := json.NewDecoder(listResp2.Body).Decode(&listOut2); err != nil {
		t.Fatalf("decode list2 response: %v", err)
	}
	if listOut2.TotalRows != 0 || len(listOut2.Rows) != 0 {
		t.Fatalf("expected 0 rows after delete, got %+v", listOut2)
	}
}
