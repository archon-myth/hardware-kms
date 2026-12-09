# Architecture Blueprint: Hardware-Presence KMS & Cryptographic Signing Appliance

> **Target Platform:** Raspberry Pi 3 Model B+ (ARM64, 1GB RAM, Raspberry Pi OS Lite 64-bit)  
> **Core Runtime:** Go (`GOOS=linux GOARCH=arm64`)  
> **Module Name:** `hardware-kms`

เอกสารนี้เป็น **สัญญากลาง (Contract)** สำหรับทีมพัฒนาทั้ง 4 คน เพื่อให้สามารถพัฒนาและทดสอบแต่ละโมดูลแบบแยกส่วน (Decoupled) แล้วนำมาประกอบกันใน `cmd/kms-server` ได้ทันที

---

## 1. การแบ่งหน้าที่ในทีม (4-Person Ownership)

| คนที่ | บทบาท / โมดูล | Package / Directory | สิ่งที่ต้องส่งมอบ |
| :--- | :--- | :--- | :--- |
| **1 (Architect)** | Volatile Key Storage, Unseal & Crypto Engine | `internal/interfaces.go`, `internal/crypto/`, `internal/gpio/mock.go` | State Machine (`SEALED`/`READY`), `mlock`, `Zeroize()`, 2-of-3 SSS, AES-256-GCM, Ed25519, HMAC-SHA256, Mock GPIO |
| **2 (Hardware)** | GPIO Hardware Gate (`/dev/gpiochip0`) | `internal/gpio/pi.go` | Implementation ของ `HardwareGate` ด้วย `github.com/warthog618/go-gpiocdev` (Debounce 50ms, LEDs, Buzzer, Panic 5s) |
| **3 (Network/API)** | mTLS Gateway, Rate Limiter, Nonce & Mock Client | `internal/api/`, `cmd/kms-server/`, `cmd/mock-client/`, `scripts/` | Internal CA + mTLS Server, Replay Protection (Nonce), Policy Routing, Mock App Server Client |
| **4 (Audit/Forensics)** | Hash-Chained Audit Log & Offline CLI Verifier | `internal/audit/`, `cmd/audit-verifier/` | Append-only `logs/audit.ndjson` + SHA-256 Hash Chain + Ed25519 Signature + Offline CLI Verifier |

---

## 2. Shared Go Interfaces (`internal/interfaces.go`)

ทุก Package ต้องอ้างอิง Interface และ Data Types จาก `hardware-kms/internal` โดยตรง:

- **`CryptoEngine`**: จัดการ State (`SEALED` / `READY`), Unseal ด้วย 2-of-3 Key Shares, `Zeroize()`, `GenerateDEK()`, `UnwrapDEK()`, `Sign()`, `PublicKey()`, และ `BlindIndex()`
- **`HardwareGate`**: จัดการ Physical Presence Gate (Approve/Deny/Panic), ควบคุมไฟ LED (Yellow/Green/Red) และ Active Buzzer พร้อม Timeout ผ่าน `context.Context`
- **`AuditLogger`**: บันทึกเหตุการณ์แบบ Append-only พร้อมผูก Hash Chain (`H_n`) และ Digital Signature

> ดูรายละเอียด Signature ของแต่ละเมธอดได้ใน [internal/interfaces.go](file:///A:/SUT-CPE29/OS/hardware-kms/internal/interfaces.go)

---

## 3. GPIO Pin Mapping (3.3V Logic — สำหรับคนที่ 2)

| Component | BCM Pin | Physical Pin | Mode / Configuration | Behavior |
| :--- | :--- | :--- | :--- | :--- |
| **Push Button (Approve)** | `GPIO 17` | Pin 11 (+ Pin 9 GND) | Input, Internal Pull-Up, Edge Falling, Software Debounce `50ms` | อนุมัติคำขอระดับ Critical |
| **Push Button (Deny / Panic)** | `GPIO 27` | Pin 13 (+ Pin 14 GND) | Input, Internal Pull-Up, Edge Falling/Rising, Debounce `50ms` | กดสั้น = ปฏิเสธคำขอ, กดค้าง `5s` = Panic Zeroize |
| **LED เหลือง (Pending)** | `GPIO 22` | Pin 15 (+ Pin 20 GND) | Output (220Ω–330Ω) | กะพริบระหว่างรอ Physical Approval |
| **LED เขียว (Ready / Approved)** | `GPIO 23` | Pin 16 (+ Pin 25 GND) | Output (220Ω–330Ω) | ติดค้างเมื่อ `READY`, กะพริบยืนยันเมื่ออนุมัติสำเร็จ |
| **LED แดง (Sealed / Alert)** | `GPIO 24` | Pin 18 (+ Pin 30 GND) | Output (220Ω–330Ω) | ติดค้างเมื่อ `SEALED` หรือเมื่อเกิด Auth/API Alert |
| **Active Buzzer (3.3V)** | `GPIO 25` | Pin 22 (+ Pin 34 GND) | Output | ส่งเสียงเตือนสั้นๆ เมื่อมีคำขอ Critical เข้าคิว |

---

## 4. REST API Specification (mTLS Gateway — สำหรับคนที่ 3)

ทุก Endpoint (ยกเว้นตามที่ระบุ) ต้องผ่าน **Mutual TLS (mTLS)** โดยตรวจสอบ X.509 Client Certificate จาก Internal CA และดึง `ClientID` จาก `Certificate.Subject.CommonName`

### 4.1 System & Lifecycle Endpoints

| Method & Path | Policy | Request Body (JSON) | Response Body (JSON) | Status Codes |
| :--- | :--- | :--- | :--- | :--- |
| `GET /v1/health` | Public (mTLS) | - | `{"state":"SEALED\|READY"}` | `200 OK` |
| `POST /v1/unseal` | Admin (mTLS) | `{"shares":["<b64>","<b64>"]}` | `{"state":"READY","public_key":"<b64>"}` | `200`, `400`, `401` (ผิด 3 ครั้งติด -> Panic Zeroize) |
| `POST /v1/seal` | Admin (mTLS) | - | `{"state":"SEALED"}` | `200 OK` |

### 4.2 Cryptographic Operations

| Method & Path | Policy | Request Body (JSON) | Response Body (JSON) | Status Codes |
| :--- | :--- | :--- | :--- | :--- |
| `POST /v1/keys/dek` | **Routine** (Rate Limited) | `{"nonce":"<uuid>"}` | `{"plaintext_dek":"<b64>","encrypted_dek":"<b64>"}` | `200`, `409` (if `SEALED`), `429` |
| `POST /v1/keys/decrypt` | **Critical** (GPIO 15s + Nonce) | `{"encrypted_dek":"<b64>","context":"<desc>","nonce":"<uuid>"}` | `{"plaintext_dek":"<b64>"}` | `200`, `403` (Deny/Timeout), `409` (if `SEALED`) |
| `POST /v1/sign` | **Critical** (GPIO 15s + Nonce) | `{"payload":"<b64>","context":"<desc>","nonce":"<uuid>"}` | `{"signature":"<b64>","public_key":"<b64>"}` | `200`, `403` (Deny/Timeout), `409` (if `SEALED`) |
| `POST /v1/blind-index` | **Routine** (Rate Limited) | `{"value":"<b64>","nonce":"<uuid>"}` | `{"index":"<hex>"}` | `200`, `409` (if `SEALED`), `429` |

**หมายเหตุการจัดการ Replay Attack & Concurrency:**
- คำขอทุกตัวต้องแนบ `nonce` (เช่น UUIDv4) และ Server ต้องเก็บ Cache ของ Nonce ที่ใช้แล้วเพื่อปฏิเสธ Replay Attack (`400 Bad Request` / `403 Forbidden`)
- คำขอระดับ **Critical** (`decrypt`, `sign`) ต้องเรียก `HardwareGate.RequestApproval(ctx, req)` ด้วย `context.WithTimeout(ctx, 15*time.Second)`:
  - หากได้ `DecisionApproved` -> ดำเนินการ Crypto และคืน `200 OK`
  - หากได้ `DecisionDenied` หรือ `context.DeadlineExceeded` -> คืน `403 Forbidden` และเปิดไฟ LED แดง
  - หากได้ `DecisionPanic` -> เรียก `CryptoEngine.Zeroize()`, เปลี่ยนไฟเป็น `SEALED`, และคืน `403 Forbidden`

---

## 5. Audit Log JSON Schema (`logs/audit.ndjson` — สำหรับคนที่ 4)

จัดเก็บแบบ **Append-only NDJSON** (1 JSON object ต่อ 1 บรรทัด) โดยทุกเหตุการณ์สำคัญ (`BOOT`, `UNSEAL`, `SEAL`, `ZEROIZE`, `ENCRYPT`, `DECRYPT`, `SIGN`, `BLIND_INDEX`, `PHYSICAL_APPROVE`, `PHYSICAL_DENY`, `TIMEOUT`, `AUTH_FAILED`) ต้องถูกบันทึก

### 5.1 Hash Chain Formula

ตามสเปก Layer 5:

```text
H_n = SHA256(H_{n-1} || "|" || Timestamp || "|" || ClientID || "|" || Action || "|" || Status)
```

- **Genesis Hash (`H_0`):** `"0000000000000000000000000000000000000000000000000000000000000000"` (64 zeros hex)
- **Timestamp:** `RFC3339Nano` ในโซนเวลา UTC (เช่น `"2026-12-09T06:00:00.123456789Z"`)
- **Encoding:** `H_n` แปลงเป็น lowercase hexadecimal string (64 ตัวอักษร)
- **Signature:** ใช้ Ed25519 Private Key ของ KMS (เมื่ออยู่ในสถานะ `READY`) เซ็นทับ bytes ของ `H_n` (hex string) แล้ว encode เป็น Base64 (หากเครื่องอยู่ในสถานะ `SEALED` เช่นตอน `BOOT` หรือ `AUTH_FAILED` ก่อน Unseal ให้ใส่ `signature: ""`)

### 5.2 JSON Schema Example

```json
{
  "seq": 1,
  "timestamp": "2026-12-09T06:00:00.123456789Z",
  "client_id": "app-server-01",
  "action": "DECRYPT",
  "status": "PHYSICAL_APPROVE",
  "detail": "tx_id=99182",
  "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
  "hash": "a3f9c2e1...",
  "signature": "base64-ed25519-sig..."
}
```

### 5.3 Offline CLI Verifier (`cmd/audit-verifier`)

- อ่านไฟล์ `logs/audit.ndjson` ทีละบรรทัด
- ตรวจสอบ `seq` ต่อเนื่อง (`1, 2, 3, ...`)
- ตรวจสอบ `record.prev_hash == previous_record.hash`
- คำนวณ `SHA256(prev_hash + "|" + timestamp + "|" + client_id + "|" + action + "|" + status)` เทียบกับ `record.hash`
- ถ้าระบุ `--pubkey <path/base64>` ให้ตรวจสอบ `ed25519.Verify` กับ `record.signature` สำหรับรายการที่มีลายเซ็น
