package main

import (
	"bytes"
	"context"
	"crypto/rand"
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

func TestClinicDBPersistence(t *testing.T) {
	dbFile := filepath.Join(t.TempDir(), "data", "clinic.db")
	store, err := openClinicDB(dbFile)
	if err != nil {
		t.Fatalf("openClinicDB: %v", err)
	}

	rec, totalRecs, err := store.InsertRecord("idx-hn-1", "dek-enc-1", "cipher-visit-1")
	if err != nil {
		t.Fatalf("InsertRecord: %v", err)
	}
	if rec.ID != 1 || totalRecs != 1 {
		t.Fatalf("unexpected record: %+v total=%d", rec, totalRecs)
	}

	certNo, err := store.NextCertNo()
	if err != nil {
		t.Fatalf("NextCertNo: %v", err)
	}
	cert, totalCerts, err := store.InsertCertificate(certNo, "idx-hn-1", "cert-payload", "sig-b64", "pub-b64")
	if err != nil {
		t.Fatalf("InsertCertificate: %v", err)
	}
	if cert.ID != 1 || totalCerts != 1 || !strings.HasPrefix(cert.CertNo, "MC-") {
		t.Fatalf("unexpected cert: %+v total=%d", cert, totalCerts)
	}

	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := openClinicDB(dbFile)
	if err != nil {
		t.Fatalf("reopen openClinicDB: %v", err)
	}
	defer reopened.Close()

	matches, total, err := reopened.SearchRecordsByBlindIndex("idx-hn-1")
	if err != nil || total != 1 || len(matches) != 1 || matches[0].Ciphertext != "cipher-visit-1" {
		t.Fatalf("SearchRecordsByBlindIndex after reopen failed: matches=%+v total=%d err=%v", matches, total, err)
	}

	certs, err := reopened.ListCertificates()
	if err != nil || len(certs) != 1 || certs[0].CertNo != certNo {
		t.Fatalf("ListCertificates after reopen failed: certs=%+v err=%v", certs, err)
	}
}

func TestClinicAppEndToEnd(t *testing.T) {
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

	// Preload two physical approvals: one for record decrypt, one for certificate sign.
	gate := gpio.NewMockHardwareGate(bytes.NewBufferString("a\na\n"), io.Discard)
	defer gate.Close()

	kmsAPI := api.NewServer(eng, gate, nil)
	kmsTS := httptest.NewServer(kmsAPI.Handler())
	defer func() {
		kmsAPI.Close()
		kmsTS.Close()
	}()

	dbFile := filepath.Join(t.TempDir(), "clinic.db")
	store, err := openClinicDB(dbFile)
	if err != nil {
		t.Fatalf("openClinicDB: %v", err)
	}
	defer store.Close()

	clinicTS := httptest.NewServer(newClinicHandler(kmsTS.Client(), kmsTS.URL, store))
	defer clinicTS.Close()

	// 1. Check status endpoint reports READY.
	stResp, err := http.Get(clinicTS.URL + "/api/clinic/status")
	if err != nil {
		t.Fatalf("GET /api/clinic/status: %v", err)
	}
	defer stResp.Body.Close()
	var statusOut struct {
		KMSReachable bool   `json:"kms_reachable"`
		KMSState     string `json:"kms_state"`
	}
	if err := json.NewDecoder(stResp.Body).Decode(&statusOut); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !statusOut.KMSReachable || statusOut.KMSState != "READY" {
		t.Fatalf("unexpected clinic status: %+v", statusOut)
	}

	// 2. Save patient treatment record (Routine, no plaintext stored in SQLite).
	recBody, _ := json.Marshal(map[string]string{
		"hn":           "HN-6900142",
		"patient_name": "Somchai Jaidee",
		"age":          "48",
		"gender":       "M",
		"department":   "OPD",
		"doctor":       "Dr.Somying",
		"symptoms":     "Headache",
		"diagnosis":    "Hypertension Stage 2",
		"allergy":      "Penicillin",
		"medication":   "Amlodipine 5mg",
	})
	saveResp, err := http.Post(clinicTS.URL+"/api/clinic/records", "application/json", bytes.NewReader(recBody))
	if err != nil {
		t.Fatalf("POST /api/clinic/records: %v", err)
	}
	defer saveResp.Body.Close()
	if saveResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(saveResp.Body)
		t.Fatalf("save record status=%d body=%s", saveResp.StatusCode, raw)
	}
	var saveOut struct {
		Row       medicalRecordRow `json:"row"`
		TotalRows int              `json:"total_rows"`
	}
	if err := json.NewDecoder(saveResp.Body).Decode(&saveOut); err != nil {
		t.Fatalf("decode saveOut: %v", err)
	}
	if strings.Contains(saveOut.Row.Ciphertext, "Hypertension") || strings.Contains(saveOut.Row.Ciphertext, "Somchai") {
		t.Fatalf("ciphertext leaked plaintext patient details")
	}

	// 3. Search by HN using Blind Index.
	searchBody, _ := json.Marshal(map[string]string{"hn": "HN-6900142"})
	searchResp, err := http.Post(clinicTS.URL+"/api/clinic/records/search", "application/json", bytes.NewReader(searchBody))
	if err != nil {
		t.Fatalf("POST /api/clinic/records/search: %v", err)
	}
	defer searchResp.Body.Close()
	var searchOut struct {
		Found   bool               `json:"found"`
		Matches []medicalRecordRow `json:"matches"`
	}
	if err := json.NewDecoder(searchResp.Body).Decode(&searchOut); err != nil {
		t.Fatalf("decode searchOut: %v", err)
	}
	if !searchOut.Found || len(searchOut.Matches) != 1 {
		t.Fatalf("expected 1 match, got %+v", searchOut)
	}

	// 4. Decrypt patient record (triggers first 'a' approval).
	decResp, err := http.Post(fmt.Sprintf("%s/api/clinic/records/%d/decrypt", clinicTS.URL, saveOut.Row.ID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST decrypt: %v", err)
	}
	defer decResp.Body.Close()
	if decResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(decResp.Body)
		t.Fatalf("decrypt status=%d body=%s", decResp.StatusCode, raw)
	}
	var decOut struct {
		Record patientVisitPayload `json:"record"`
	}
	if err := json.NewDecoder(decResp.Body).Decode(&decOut); err != nil {
		t.Fatalf("decode decOut: %v", err)
	}
	if decOut.Record.HN != "HN-6900142" || decOut.Record.Diagnosis != "Hypertension Stage 2" {
		t.Fatalf("unexpected decrypted record: %+v", decOut.Record)
	}

	// 5. Issue Ed25519-signed medical certificate (triggers second 'a' approval).
	certBody, _ := json.Marshal(map[string]string{
		"hn":           "HN-6900142",
		"patient_name": "Somchai Jaidee",
		"doctor":       "Dr.Somying",
		"department":   "OPD",
		"diagnosis":    "Hypertension Stage 2",
		"rest_days":    "3",
		"visit_date":   "2026-12-12",
	})
	certResp, err := http.Post(clinicTS.URL+"/api/clinic/certificates", "application/json", bytes.NewReader(certBody))
	if err != nil {
		t.Fatalf("POST certificates: %v", err)
	}
	defer certResp.Body.Close()
	if certResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(certResp.Body)
		t.Fatalf("issue cert status=%d body=%s", certResp.StatusCode, raw)
	}
	var certOut struct {
		Certificate medicalCertRow `json:"certificate"`
		TotalCerts  int            `json:"total_certs"`
	}
	if err := json.NewDecoder(certResp.Body).Decode(&certOut); err != nil {
		t.Fatalf("decode certOut: %v", err)
	}
	if certOut.TotalCerts != 1 || certOut.Certificate.Signature == "" {
		t.Fatalf("unexpected certOut: %+v", certOut)
	}

	// 6. Verify original certificate passes, and tampered payload fails.
	verifyReq := func(payload string) bool {
		b, _ := json.Marshal(map[string]string{
			"payload":    payload,
			"signature":  certOut.Certificate.Signature,
			"public_key": certOut.Certificate.PublicKey,
		})
		resp, err := http.Post(clinicTS.URL+"/api/clinic/certificates/verify", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatalf("POST verify: %v", err)
		}
		defer resp.Body.Close()
		var out struct {
			Valid bool `json:"valid"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out.Valid
	}
	if !verifyReq(certOut.Certificate.Payload) {
		t.Fatalf("expected original certificate payload to verify")
	}
	tampered := strings.Replace(certOut.Certificate.Payload, "rest_days=3", "rest_days=30", 1)
	if verifyReq(tampered) {
		t.Fatalf("expected tampered certificate payload to fail verification")
	}
}
