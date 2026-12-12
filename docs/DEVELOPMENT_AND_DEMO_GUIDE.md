# คู่มือพัฒนา โครงสร้างไฟล์ละเอียด และการสาธิต (Development & Demo Guide)

เอกสารนี้รวม **หน้าที่ของทุกไฟล์ในโปรเจกต์**, **ความเข้าใจที่ถูกต้องเรื่อง Key 2-of-3 กับปุ่มกด**, **วิธีเปิด Terminal และคำสั่งรันจริงทั้งหมด**, และ **สคริปต์สาธิตต่ออาจารย์**

---

## 1. เคลียร์ความเข้าใจ: "Key 2-of-3" กับ "ปุ่มกด 2 ปุ่ม" คนละเรื่องกัน!

| หัวข้อ | คืออะไร? | ใช้ทำอะไร? | วิธีใช้งาน |
| :--- | :--- | :--- | :--- |
| **Key 2-of-3** *(Shamir's Secret Sharing)* | **ข้อความ/รหัส Base64 จำนวน 3 ชุด** (`Share 1`, `Share 2`, `Share 3`) | ใช้สำหรับ **Unseal (ปลดล็อกเครื่องตอนเปิดใหม่)** เพื่อประกอบเป็น Master Key ใน RAM | ส่งผ่านคำสั่ง `./mock-client --action unseal --shares "<Share_1>,<Share_3>"` (ใช้ 2 ใน 3 ชุด) **ไม่ต้องกดปุ่มบนบอร์ด** |
| **ปุ่มกด 2 ปุ่มบนบอร์ด** *(Physical Presence)* | **สวิตช์ฮาร์ดแวร์จริง** (`GPIO 17` = Approve, `GPIO 27` = Deny/Panic) | ใช้สำหรับ **อนุมัติ/ปฏิเสธคำสั่งเสี่ยงสูง** (`decrypt`, `sign`) หรือสั่งล้าง RAM ฉุกเฉิน | กดด้วยมือตอน LED เหลืองกะพริบ + Buzzer ดัง (หรือพิมพ์ `a`/`d`/`p` ในโหมด `--mock-gpio=true`) |

---

## 2. โครงสร้างโปรเจกต์และหน้าที่ของทุกไฟล์ (ทำอะไรได้บ้าง)

| ไฟล์ / โฟลเดอร์ | หน้าที่และความสามารถ |
| :--- | :--- |
| **`internal/interfaces.go`** | สัญญากลาง (Go Interfaces) กำหนดเมธอดของ `CryptoEngine`, `HardwareGate`, `HardwareMonitor` (Read-only telemetry), `AuditLogger`, สถานะ `SEALED`/`READY`, `HardwareStatus`/`HardwareEvent` และ `AuditRecord` |
| **`internal/crypto/engine.go`** | **Layer 2 & 3:** State Machine (`SEALED`↔`READY`) แบบ Thread-safe (`sync.RWMutex`), `Zeroize()` เขียน `0x00` ทับกุญแจใน RAM + `runtime.KeepAlive()`, Unseal 2-of-3 Shamir (ผิด 3 ครั้งติดทำ Panic Zeroize), Envelope Encryption (`AES-256-GCM`), Digital Signing (`Ed25519`), และ Blind Indexing (`HMAC-SHA256`) |
| **`internal/crypto/mlock_linux.go`** | ล็อกหน้าหน่วยความจำ RAM ของกุญแจด้วย `unix.Mlock` / `unix.Munlock` บน Linux/Raspberry Pi เพื่อป้องกัน Kernel ย้ายกุญแจลง Swap/MicroSD |
| **`internal/crypto/mlock_other.go`** | ตัวช่วยสำหรับ `!linux` (Windows/macOS) เพื่อให้คอมไพล์และทดสอบบนโน๊ตบุ๊คได้โดยไม่ติด error |
| **`internal/gpio/state.go`** | **Layer 4 Telemetry Tracker:** เก็บสถานะ LED เขียว/เหลือง/แดง, Buzzer, สถานะปุ่มกด, ตัวนับ และประวัติการกดปุ่มล่าสุด 25 เหตุการณ์แบบ Thread-safe พร้อมกระจายสัญญาณ SSE Real-time ให้ผู้ฟังทุกช่อง |
| **`internal/gpio/mock.go`** | **Layer 4 (ไม่มีบอร์ด):** จำลองปุ่มกดผ่าน Terminal (พิมพ์ `a` Approve, `d` Deny, `p` Panic) รองรับการทดสอบปุ่มตอนเครื่องว่าง (`IDLE_TEST` / `IDLE_PANIC`) และส่งสถานะขึ้นหน้าเว็บผ่าน `HardwareMonitor` |
| **`internal/gpio/pi.go`** | **Layer 4 (บอร์ด Pi จริง):** คุม `/dev/gpiochip0` ด้วย `go-gpiocdev` (Debounce 50ms, จับทั้งขอบขาลง/ขาขึ้น `WithBothEdges` บน GPIO 17 & 27, Timeout 15 วิ, กด Deny ค้าง 5 วิสั่ง `OnPanicZeroize`, คุม LED 3 สี/Buzzer และส่งสถานะปุ่มกดสดขึ้นหน้าเว็บ) |
| **`internal/gpio/pi_stub.go`** | Stub สำหรับ `!linux` เพื่อให้ `cmd/kms-server` คอมไพล์บน Windows/macOS ได้ |
| **`internal/api/server.go`** | **Layer 1:** mTLS Server (`RequireAndVerifyClientCert`), ดึง `ClientID` จาก Client Cert, **Nonce Cache** กัน Replay Attack, **Rate Limiter**, REST Endpoints และ SSE Stream (`/v1/hardware/stream`) |
| **`internal/audit/logger.go`** | **Layer 5:** บันทึก `logs/audit.ndjson` แบบ Append-only ผูกสายโซ่ `SHA256(H_{n-1} \| Timestamp \| ClientID \| Action \| Status)` พร้อมลายเซ็น Ed25519 และฟังก์ชัน `VerifyFile` |
| **`cmd/kms-server/main.go`** | โปรแกรม Server หลัก เชื่อมทั้ง 5 Layer เข้าด้วยกัน รองรับ `--init-keys`, `--mock-gpio`, `--key-hash`, `--cert`, `--key`, `--ca`, `--audit-log` |
| **`cmd/mock-client/main.go`, `web.go`, `web.html`** | โปรแกรมจำลอง App Server (CLI + Terminal UI + Web UI) ยิง mTLS API เข้าหา `kms-server`, ทำ SSE Proxy (`/api/hardware/stream`) และแสดงแผง **Live External Hardware Monitor** บนเบราว์เซอร์ |
| **`cmd/audit-verifier/main.go`** | เครื่องมือ CLI ตรวจสอบความถูกต้องของ `logs/audit.ndjson` แบบ Offline (ตรวจ Hash Chain + Ed25519 Signature) |
| **`scripts/gen_certs.sh`** | สคริปต์ OpenSSL สร้าง Internal CA (`ca.crt`), Server Cert (`server.crt` สำหรับ `kms.local`/`localhost`), และ Client Cert (`client.crt` สำหรับ `app-server-01`) |
| **`internal/*/*_test.go`** | ชุด Unit Tests ทดสอบ Crypto Engine, Mock GPIO, Audit Tamper Detection และ API End-to-End |

---

## 3. สเปกอ้างอิงสำหรับทีม (GPIO, API, Audit Schema)

### 3.1 ผังขา GPIO (3.3V Logic — Raspberry Pi 3 Model B+)
- `GPIO 17` (Pin 11 + Pin 9 GND): ปุ่ม **Approve** (Pull-Up, Falling Edge, Debounce 50ms)
- `GPIO 27` (Pin 13 + Pin 14 GND): ปุ่ม **Deny / Panic** (Pull-Up, Both Edges — กดสั้น = Deny, กดค้าง 5 วิ = Panic Zeroize)
- `GPIO 22` (Pin 15 + Pin 20 GND): **LED เหลือง** (ต่อ R 220–330Ω) — กะพริบเมื่อรอ Approval
- `GPIO 23` (Pin 16 + Pin 25 GND): **LED เขียว** (ต่อ R 220–330Ω) — ติดเมื่อ `READY`
- `GPIO 24` (Pin 18 + Pin 30 GND): **LED แดง** (ต่อ R 220–330Ω) — ติดเมื่อ `SEALED` / Alert
- `GPIO 25` (Pin 22 + Pin 34 GND): **Active Buzzer (3.3V)** — ส่งเสียงเตือนคำขอ Critical

### 3.2 REST API & SSE Telemetry Endpoints (mTLS `:8443`)
- `GET /v1/health` -> ดูสถานะ (`SEALED` / `READY`), `key_in_ram`, `mem` (`VmLck`, `VmRSS`, `Swap`) และ `last_audit_hash`
- `GET /v1/audit` -> ดึงประวัติ Audit Log ล่าสุดพร้อมผลตรวจความถูกต้องของ Hash Chain
- `GET /v1/hardware` (**Read-Only Telemetry**) -> ดู Snapshot ล่าสุดของ LED 3 สี, Buzzer, สถานะปุ่ม Approve/Deny, ตัวนับการกดปุ่ม และประวัติการกดปุ่มภายนอก 25 ครั้งล่าสุด
- `GET /v1/hardware/stream` (**Read-Only SSE `text/event-stream`**) -> สตรีมสถานะปุ่มกดภายนอก/LED/Buzzer แบบ Real-time ทันทีที่กดปุ่ม (ไม่สามารถสั่ง Approve ผ่าน API ได้ จึงยังคงหลัก Physical Presence 100%)
- `POST /v1/unseal` -> ส่ง `{"shares":["<b64>","<b64>"]}` (ผิด 3 ครั้ง -> Panic Zeroize)
- `POST /v1/seal` -> สั่ง `Zeroize()` กลับเป็น `SEALED`
- `POST /v1/keys/dek` (**Routine**) -> ส่ง `{"nonce":"..."}` ได้ `plaintext_dek`, `encrypted_dek`
- `POST /v1/keys/decrypt` (**Critical**, รอปุ่ม 15 วิ) -> ส่ง `{"encrypted_dek":"...","context":"...","nonce":"..."}`
- `POST /v1/sign` (**Critical**, รอปุ่ม 15 วิ) -> ส่ง `{"payload":"<b64>","context":"...","nonce":"..."}`
- `POST /v1/blind-index` (**Routine**) -> ส่ง `{"value":"<b64>","nonce":"..."}`

---

## 4. Flow ตั้งแต่เปิดเครื่องจนจบ (เรียงตามลำดับเวลาจริง)

### ขั้นที่ 1: เปิด Raspberry Pi และเตรียมโปรแกรม (ทำบน Pi ผ่าน SSH)

1. เปิดเครื่อง Raspberry Pi (ต่อ Wi-Fi วงเดียวกับโน๊ตบุ๊ค) แล้วเปิด Terminal บนโน๊ตบุ๊คเชื่อม SSH เข้าไป:
   ```bash
   ssh admin@kms.local
   ```
2. ปิด Swap ถาวร (กันกุญแจหลุดลง SD Card) และดึงโค้ด + Build โปรแกรมทั้ง 3 ตัว:
   ```bash
   sudo swapoff -a
   sudo systemctl disable dphys-swapfile
   free -h                            # เช็กว่า Swap เป็น 0B

   cd ~/hardware-kms                  # ถ้ายังไม่มีให้รัน: git clone git@github.com:archon-myth/hardware-kms.git && cd hardware-kms
   git pull origin main
   go test -v ./...                   # รัน Unit Test ยืนยันว่าผ่านหมด
   go build -o kms-server ./cmd/kms-server
   go build -o mock-client ./cmd/mock-client
   go build -o audit-verifier ./cmd/audit-verifier
   ```

### ขั้นที่ 2: สร้าง Certs (mTLS) และสร้าง Key 2-of-3 (ทำครั้งเดียว)

1. **บน Raspberry Pi** — สร้างใบรับรอง mTLS และสร้างชุดกุญแจ 2-of-3:
   ```bash
   bash scripts/gen_certs.sh          # สร้าง certs/ca.crt, server.crt, client.crt
   ./kms-server --init-keys           # จดค่า KMS_KEY_HASH, Share 1, Share 2, Share 3 เก็บไว้
   rm -f logs/audit.ndjson            # ล้าง Log เก่าให้ seq เริ่มที่ 1
   ```
2. **บนโน๊ตบุ๊ค (PowerShell)** — ก๊อปใบรับรองฝั่ง Client (`certs/`) มาไว้ในโน๊ตบุ๊ค:
   ```powershell
   cd A:\SUT-CPE29\OS\hardware-kms
   scp -r admin@kms.local:~/hardware-kms/certs .
   ```
   *(หมายเหตุ: ถ้าโน๊ตบุ๊ค Windows ติด Application Control บล็อก `link.exe` ให้รัน `./mock-client` จาก **Terminal 3 ที่ SSH เข้า Pi** หรือใน **WSL** แทนได้ผลเหมือนกัน)*

### ขั้นที่ 3: เปิด 4 หน้าต่าง Terminal เตรียมพร้อม

เปิดหน้าต่าง Terminal แยกเป็น **4 ช่อง** วางเรียง 4 มุมจอ:

| ช่อง | เครื่องที่รัน | คำสั่งที่พิมพ์เปิดค้างไว้ |
| :--- | :---: | :--- |
| **Terminal 1** | **Raspberry Pi** (SSH) | `cd ~/hardware-kms`<br>มีปุ่มจริง: `sudo KMS_KEY_HASH="<KMS_KEY_HASH>" ./kms-server --mock-gpio=false`<br>ไม่มีปุ่ม: `KMS_KEY_HASH="<KMS_KEY_HASH>" ./kms-server --mock-gpio=true` |
| **Terminal 2** | **Raspberry Pi** (SSH) | `watch -n 1 'free -h \| grep -i swap; echo "---"; grep -E "VmRSS\|VmLck" /proc/$(pgrep kms-server)/status'` |
| **Terminal 3** | **โน๊ตบุ๊ค** *(หรือ SSH Pi อีกช่อง)* | เตรียมรัน `./mock-client` ตามขั้นที่ 4 |
| **Terminal 4** | **Raspberry Pi** (SSH) | `cd ~/hardware-kms && tail -f logs/audit.ndjson \| jq .` |

*(ณ จุดนี้: Terminal 1 ขึ้น `state=SEALED`, Terminal 2 เห็น `Swap: 0B` และ `VmLck: 0 kB`, Terminal 4 ขึ้น `BOOT`, บนบอร์ด **LED แดงติด**)*

---

## 5. ขั้นที่ 4: ลำดับการยิงทดสอบและกดปุ่มใน Terminal 3 (อธิบายโดยละเอียด)

> **ภาพรวม:** Terminal 3 (`mock-client`) ทำตัวเป็น **App Server** ที่ขอใช้กุญแจจาก Raspberry Pi (`kms-server`) ผ่านท่อ **mTLS** (ยืนยันตัวตนด้วย `client.crt` ก่อนเสมอ ถ้าไม่มีใบรับรอง Pi จะตัดทิ้งทันที)
>
> **วิธีรันแบบง่าย (เลือกได้ 2 แบบใน Terminal 3 บน Pi):**
> - **แบบ Web UI ธีม Terminal (แนะนำสำหรับพรีเซนต์):** รัน `./mock-client --web :8080` แล้วเปิด **`http://kms.local:8080`** บนเบราว์เซอร์ของโน๊ตบุ๊ค (กดปุ่ม Unseal, เข้ารหัส/ถอดรหัสข้อความจริง, Sign, Blind Index, Replay และดู Terminal Log สดได้ในหน้าเดียว)
> - **แบบ Terminal UI:** รัน `./mock-client` แล้วเลือกเมนู **`[1]`–`[8]`** บน Terminal ได้เลย (เมนู `[3]` พิมพ์ข้อความจริงเพื่อเข้ารหัส และเมนู `[4]` ถอดกลับมาเป็นข้อความเดิมหลังกด Approve)
>
> **หมายเหตุสำคัญเรื่อง `--addr`:**
> - ถ้ารัน `./mock-client` จาก **Terminal 3 ที่ SSH เข้าไปใน Raspberry Pi เอง** ให้ใช้ **`https://localhost:8443`**
> - ถ้ารันจากเครื่อง Windows แล้วติด Application Control บล็อก `.exe` ให้ใช้การ SSH เข้า Pi ใน Terminal 3 แทน (ดูวิธีแก้ปัญหาเพิ่มเติมใน [README.md](../README.md))

### 5.0 โชว์การปิด Swap ของ OS (จากมี ~904Mi ให้เหลือ 0B)
- **สิ่งที่ชี้ให้อาจารย์ดู (ก่อนปิด Swap):**
  - รัน `free -h` บน Pi (หรือดูช่อง **`OS SWAP`** บนหน้า Web UI) จะเห็นว่ามีพื้นที่ Swap อยู่ประมาณ **`904Mi` (`926716 kB`)**
  - **หมายความว่า:** โดยปกติหาก RAM ใกล้เต็ม Linux Kernel อาจย้ายข้อมูลใน RAM ลงไปพักในพื้นที่ Swap (หรือ MicroSD) ซึ่งเสี่ยงต่อการที่กุญแจจะหลุดลงดิสก์
- **การกระทำ:** รันคำสั่ง `sudo swapoff -a` บน Pi
- **ผลลัพธ์ (หลังปิด Swap):**
  - `free -h` จะเหลือ **`Swap: 0B`** และช่อง **`OS SWAP`** บนหน้า Web UI เปลี่ยนเป็นสีเขียว **`0 kB (DISABLED / SAFE)`** ทันที
  - **หมายความว่า:** ระบบปิด Swap ของ OS แล้ว 100% เมื่อทำงานร่วมกับ **`unix.Mlock`** ตอน Unseal จะการันตีได้ว่า Master Key อยู่ใน Volatile RAM เท่านั้น ไม่มีทางถูกเขียนลง MicroSD Card

### 5.1 ลองยิงก่อน Unseal (`--action dek`)
- **คำสั่งใน Terminal 3:**
  ```bash
  ./mock-client --addr https://kms.local:8443 --action dek
  ```
- **ทำไปเพื่อพิสูจน์อะไร:** พิสูจน์ระบบ **Sealed-on-Boot** ว่าตอนเปิดเครื่องใหม่บน Raspberry Pi ไม่มี Master Key เก็บไว้บน MicroSD Card เลย
- **ผลลัพธ์:** `kms-server` ปฏิเสธทันทีด้วย **`HTTP 409 Conflict`** (`engine is sealed`)

### 5.2 ปลดล็อกเครื่องด้วย Key 2-of-3 (`--action unseal`)
- **คำสั่งใน Terminal 3:** *(เลือกส่ง 2 ใน 3 ชิ้น เช่น Share 1 + Share 3 จากขั้นที่ 2)*
  ```bash
  ./mock-client --addr https://kms.local:8443 --action unseal --shares "<Share_1>,<Share_3>"
  ```
- **เบื้องหลังเกิดอะไรขึ้น:**
  1. `kms-server` ใช้ Shamir's Secret Sharing รวม `Share 1` + `Share 3` กลับเป็น **Master Key 256-bit**
  2. นำ Master Key ไป Hash เทียบกับ `KMS_KEY_HASH` (ถ้าส่งผิด 3 ครั้งติดจะสั่ง Panic ล้าง RAM ทันที!)
  3. เรียก **`unix.Mlock`** ล็อก Master Key, Pepper Key และ Ed25519 Key ไว้ใน **RAM เท่านั้น**
- **สิ่งที่ชี้ให้อาจารย์ดู:**
  - Terminal 3: **`HTTP 200 OK`** (`state: "READY"`)
  - บนบอร์ด: ไฟแดงดับ -> **LED เขียวติด**
  - **Terminal 2:** ค่า **`VmLck` เพิ่มขึ้นทันที** (พิสูจน์ว่าล็อก RAM จริง!)
  - Terminal 4: ขึ้น Record `UNSEAL`

### 5.3 ยิง Routine API — ขอ DEK (`--action dek`)
- **คำสั่งใน Terminal 3:**
  ```bash
  ./mock-client --addr https://kms.local:8443 --action dek
  ```
  - **ความหมายของคำสั่ง:**
    - `./mock-client` = รันโปรแกรมจำลอง App Server (Client) โดยใช้ใบรับรอง `certs/client.crt` ยืนยันตัวตน mTLS อัตโนมัติ
    - `--addr https://kms.local:8443` = ระบุที่อยู่ของ KMS Server บน Raspberry Pi (พอร์ต `8443`)
    - `--action dek` = สั่งยิง `POST /v1/keys/dek` เพื่อขอให้ Pi สร้าง **DEK (Data Encryption Key)** ชุดใหม่
- **สิ่งที่ถูกเข้ารหัสคืออะไร (Envelope Encryption)?**
  - **ไม่ได้ส่งข้อความลูกค้าไปให้ Pi เข้ารหัสตรงๆ** (เพราะ Pi 3 มี CPU/RAM จำกัด) แต่ Pi จะสร้างกุญแจสุ่ม 256-bit (`plaintext_dek`) แล้วใช้ **Master Key** ห่อ (เข้ารหัส) กุญแจนั้นเป็น `encrypted_dek` ส่งกลับมาให้ทั้งคู่
  - ในระบบจริง **ฝั่ง App Server** จะนำ `plaintext_dek` ไปเข้ารหัสข้อความลูกค้าเอง (เช่น `"สมชาย ยอดเงิน 50,000"`) แล้วลบ `plaintext_dek` ทิ้ง เก็บเฉพาะ `Ciphertext + encrypted_dek` ลงฐานข้อมูล
- **ทำไมไม่ต้องกดปุ่ม (Routine Policy):** การสร้าง DEK ใหม่เพื่อเข้ารหัสข้อมูลขาเข้ามีความเสี่ยงต่ำ จึงอนุมัติอัตโนมัติภายใต้ Rate Limit เพื่อไม่ให้เกิดคอขวด
- **ผลลัพธ์:** ได้ `plaintext_dek` และ `encrypted_dek` กลับมาทันที (**คัดลอก `<encrypted_dek>` เก็บไว้ใช้ในข้อ 5.4**)

### 5.4 ยิง Critical API — Decrypt DEK + กดปุ่ม Approve (`--action decrypt`)
- **คำสั่งใน Terminal 3:**
  ```bash
  ./mock-client --addr https://kms.local:8443 --action decrypt --encrypted-dek "<encrypted_dek>" --context "tx=99182"
  ```
- **การทำงานของขั้นนี้:** App Server ต้องการเปิดอ่านข้อมูลลูกค้าที่เข้ารหัสไว้ จึงส่ง **`encrypted_dek`** จากข้อ 5.3 กลับมาให้ Raspberry Pi ช่วยแกะคืนเป็น **`plaintext_dek`** (เพื่อนำไปถอดรหัสข้อความลูกค้าฝั่ง App Server ต่อ)
- **ทำไมต้องกดปุ่ม (Critical Policy):** สมมติ App Server โดนแฮกเกอร์เจาะ (RCE / SQL Injection) แฮกเกอร์จะพยายามสั่งถอดรหัสข้อมูลทั้งฐานข้อมูล ระบบ KMS จึง **ไม่ยอมแกะ `encrypted_dek` ให้ทันที**
- **สิ่งที่เกิดขึ้นและการกระทำ:**
  1. Terminal 3 จะ **ค้างรอ**
  2. บนบอร์ด Pi **LED เหลืองกะพริบ + Buzzer ดัง** นับถอยหลัง 15 วินาที
  3. **กดปุ่ม Approve (`GPIO 17`)** บนบอร์ด *(หรือพิมพ์ `a` + Enter ใน Terminal 1 ถ้าใช้ `--mock-gpio=true`)*
- **ผลลัพธ์:** **LED เขียวกะพริบ**, Terminal 3 ได้ `plaintext_dek` (**`HTTP 200 OK`**), Terminal 4 ขึ้น `PHYSICAL_APPROVE`

### 5.5 ยิง Critical API — Sign + Verify Signature + กดปุ่ม Deny / ปล่อย Timeout
- **บน Web UI (`STEP 3`):**
  1. กด **`SIGN`** -> กด Approve (`GPIO 17` / `a`) -> ได้ลายเซ็นกลับมา แล้วกด **`VERIFY`** จะขึ้นสีเขียว **`VALID SIGNATURE!`**
  2. **พิสูจน์การป้องกันปลอมแปลง:** ลองแก้ตัวเลขในช่อง Payload จาก `50000` เป็น `90000` แล้วกด **`VERIFY`** อีกรอบ -> จะขึ้นสีแดง **`INVALID SIGNATURE!`** ทันที
  3. **ทดสอบ Deny / Timeout:** กด **`SIGN`** อีกรอบแล้วกดปุ่ม **Deny (`GPIO 27`)** *(หรือพิมพ์ `d` / รอ 15 วิ)* -> โดน **`HTTP 403 Forbidden`**, ไฟแดงติด, Audit Ledger ขึ้น `PHYSICAL_DENY` / `TIMEOUT`
- **แบบคำสั่ง CLI:** `./mock-client --addr https://localhost:8443 --action sign --payload "tx=99183" --context "test-deny"`

### 5.6 ทดสอบ Blind Index & ค้นหา Mock Encrypted DB
- **บน Web UI (`STEP 3`):**
  1. กรอกเลขบัตร + ข้อมูลลับ (เช่น `1100200300401` / `สมชาย ยอด 50,000 บาท`) แล้วกด **`SAVE TO MOCK DB`** -> ระบบจะเก็บเฉพาะ **Blind Index (HMAC-SHA256)** + **Ciphertext** (ไม่มี Plaintext เก็บใน DB เลย!)
  2. กด **`SEARCH DB BY BLIND INDEX`** -> ระบบจะค้นหาแถวที่ตรงกันเจอโดยไม่ต้องถอดรหัสทั้งตาราง และส่ง `Encrypted DEK` + `Ciphertext` ไปช่อง 2 ให้กด **`ถอดรหัส`** อ่านข้อความจริงได้ทันที

### 5.7 ทดสอบการโจมตี (Replay Attack, No-Cert mTLS Fail, และ Unseal ผิด 3 ครั้ง)
- **`REPLAY ATTACK`:** ยิงคำขอเดิมด้วย `nonce` เดียวกัน **2 ครั้งติดกัน** -> รอบ 1 ผ่าน (`200 OK`), รอบ 2 โดนบล็อก **`403 Forbidden (replay detected)`**, บันทึก `AUTH_FAILED`
- **`NO CERT (mTLS FAIL)`:** ยิง API โดยไม่แนบ `client.crt` -> ถูกตัดทิ้งตั้งแต่ระดับ **TLS Handshake** (`tls: certificate required`)
- **`UNSEAL ผิด 3 ครั้ง (PANIC)`:** ต้องกด **`SEAL & ZEROIZE RAM`** ให้เครื่องอยู่ในสถานะ `SEALED` ก่อน แล้วค่อยกดปุ่มนี้ -> รอบที่ 3 จะเห็น **`panic zeroization triggered`** ทันที *(หมายเหตุ: หากกดตอนเครื่องยัง `READY` อยู่ จะได้ `HTTP 409 engine is already unsealed`)*

### 5.8 ทดสอบ Panic Zeroize & ดึงปลั๊กขโมยบอร์ด (Physical Theft)
- **แบบ A (ปุ่ม Panic — ล้าง RAM ทันที):**
  - กดปุ่ม **Deny (`GPIO 27`) ค้าง 5 วินาที** *(หรือพิมพ์ `p` + Enter ใน Mock)*
  - **เบื้องหลัง:** `PiHardwareGate` เรียก `OnPanicZeroize` -> `Engine.Zeroize()` วนเขียน `0x00` ทับทุก Byte ของ `masterKey`, `pepperKey`, `signingKey` ใน RAM พร้อม `runtime.KeepAlive()` (กัน Compiler ลบโค้ดทิ้ง) และเรียก `unix.Munlock()`
  - **ผลลัพธ์:** Terminal 1 แจ้งล้าง RAM, Terminal 2 ค่า `VmLck` ลดลง, บอร์ดกลับเป็น **LED แดง (`SEALED`)**
- **แบบ B (ดึงปลั๊กขโมยบอร์ด):**
  - Unseal ใหม่ให้ไฟเขียวติดแล้ว **ดึงปลั๊กไฟ Raspberry Pi ออกต่อหน้าอาจารย์** -> เสียบไฟเปิดใหม่
  - **ผลลัพธ์:** เครื่องจะบูตกลับมาเป็น **`SEALED`** เสมอ เพราะปิด Swap (`swapoff -a`) และไม่เคยเขียนกุญแจลง MicroSD Card กุญแจใน Volatile RAM จึงสูญหายถาวรเมื่อไฟดับ

---

## 6. ขั้นที่ 5: ปิดท้ายด้วยการตรวจ Audit Log (ทำใน Terminal 4)

1. กด `Ctrl+C` ใน **Terminal 4** เพื่อหยุด `tail -f` แล้วรัน:
   ```bash
   ./audit-verifier --file logs/audit.ndjson
   # ผล: [OK] Verified ... records in logs/audit.ndjson. Hash chain is intact.
   ```
2. ลองเปิด `logs/audit.ndjson` แก้ตัวอักษรแค่ 1 ตัว (`nano logs/audit.ndjson`) แล้วรันซ้ำ:
   ```bash
   ./audit-verifier --file logs/audit.ndjson
   # ผล: [FAIL] Tampering or corruption detected... (ชี้บรรทัดที่ถูกแก้ทันที)
   ```

---

## 7. เช็กลิสต์ก่อนเริ่มนำเสนอทุกครั้ง (Pre-Demo Quick Checklist)

1. อัปเดตโค้ดและ build ตัวล่าสุดบน Raspberry Pi:
   ```bash
   cd ~/hardware-kms && git pull origin main && go build -o kms-server ./cmd/kms-server && go build -o mock-client ./cmd/mock-client
   ```
2. ปิด Swap ก่อนเปิดเครื่องสาธิต (กรณีรีบูตเครื่องแล้ว `zram` swap เปิดกลับมา):
   ```bash
   sudo swapoff -a && free -h   # ต้องเห็น Swap: 0B
   ```
3. เปิด `./kms-server` ใน Terminal 1 และ `./mock-client --web :8080` ใน Terminal 3 แล้วเปิดเบราว์เซอร์ที่ `http://kms.local:8080` ได้เลย!

---

## 8. สรุปฟีเจอร์ Live External Hardware Monitor (ทดสอบปุ่มกดภายนอกโชว์บนหน้าเว็บแบบ Real-time)

ระบบรองรับการ **กดปุ่มภายนอกแล้วแสดงผลบนหน้าเว็บทันทีแบบ Real-time** ผ่าน **Server-Sent Events (SSE)** โดยใช้ได้ทั้งตอนเสียบบอร์ด Raspberry Pi จริง (`--mock-gpio=false`) และตอนทดสอบบนคอมพิวเตอร์โดยไม่เสียบ Pi (`--mock-gpio=true`)

### 8.1 เส้นทางข้อมูล (Read-Only Telemetry Flow)
```text
ปุ่มกดภายนอก (GPIO 17 / GPIO 27 บน Pi หรือคีย์บอร์ด a/d/p ใน Terminal ของ kms-server)
  └─▶ internal/gpio/state.go (hardwareTracker — อัปเดตสถานะปุ่ม/LED/Buzzer + ประวัติ 25 เหตุการณ์)
        └─▶ internal/api/server.go: GET /v1/hardware/stream (SSE over mTLS)
              └─▶ cmd/mock-client/web.go: GET /api/hardware/stream (SSE Proxy, Timeout=0)
                    └─▶ cmd/mock-client/web.html (EventSource — อัปเดตแผง Monitor + Console Log ทันที)
```

### 8.2 พฤติกรรมเมื่อกดปุ่มภายนอก (ตอนเครื่องว่าง vs ตอนมีคำขอ Critical)

| การกดปุ่มภายนอก | ตอนเครื่องว่าง (`IDLE` — ยังไม่มีคำขอ) | ตอนมีคำขอ Critical (`DECRYPT` / `SIGN`) |
| :--- | :--- | :--- |
| **Approve**<br>(`GPIO 17` หรือพิมพ์ `a`) | การ์ด **APPROVE BUTTON** สว่างสีเขียว + ตัวนับเพิ่ม + ขึ้น Log `[IDLE_TEST]` บนหน้าเว็บทันที *(ไม่ค้างไป auto-approve คำขอถัดไป)* | อนุมัติคำขอทันที + ปิดไฟเหลือง/Buzzer + แสดงผลถอดรหัส/ลายเซ็น + บันทึก `PHYSICAL_APPROVE` |
| **Deny (กดสั้น)**<br>(`GPIO 27` หรือพิมพ์ `d`) | การ์ด **DENY / PANIC** สว่างสีส้ม + ตัวนับเพิ่ม + ขึ้น Log `[IDLE_TEST]` บนหน้าเว็บทันที *(ไม่ค้างไปปฏิเสธคำขอถัดไป)* | ปฏิเสธคำขอทันที (`HTTP 403`) + บันทึก `PHYSICAL_DENY` |
| **Panic**<br>(`GPIO 27` ค้าง 5 วิ หรือพิมพ์ `p`) | การ์ดสว่างสีแดง **PANIC ZEROIZE!** + ล้างกุญแจใน RAM ทันที + หน้าเว็บเปลี่ยนเป็น `STATE: SEALED` + บันทึก `PANIC_ZEROIZE` | ยกเลิกคำขอ (`HTTP 403`) + ล้างกุญแจใน RAM ทันที + เปลี่ยนเป็น `STATE: SEALED` |

### 8.3 ความปลอดภัยที่ยังคงครบถ้วน
- Endpoint `/v1/hardware` และ `/v1/hardware/stream` เป็น **Read-Only Telemetry** เท่านั้น ไม่มีปุ่มสั่ง Approve จากหน้าเว็บหรือผ่านเครือข่าย จึงยังคงหลัก **Physical Presence** (แฮกเกอร์ที่ยึด App Server ได้ไม่สามารถกดอนุมัติแทนคนได้)
- ทั้ง `PiHardwareGate` (เรียก `drainChannel` ก่อนรอคำขอใหม่) และ `MockHardwareGate` (แยกโหมด `IDLE_TEST` ออกจากคิว `RequestApproval`) ป้องกันไม่ให้การกดเทสปุ่มตอนว่างค้างไปอนุมัติคำขอ Critical ในอนาคต

### 8.4 วิธีทดสอบอย่างรวดเร็วโดยไม่เสียบ Raspberry Pi (Windows)
1. สร้างใบรับรอง mTLS (ทำครั้งเดียว): `$env:MSYS_NO_PATHCONV="1"; & "C:\Program Files\Git\bin\bash.exe" scripts/gen_certs.sh`
2. สร้าง Key 2-of-3: `go run ./cmd/kms-server --init-keys`
3. Terminal 1: `$env:KMS_KEY_HASH="<KMS_KEY_HASH>"; go run ./cmd/kms-server --mock-gpio=true`
4. Terminal 2: `go run ./cmd/mock-client --web :8080` แล้วเปิด **`http://localhost:8080`**
5. ดูแถบ **`SSE: LIVE (MOCK-TERMINAL)`** แล้วลองพิมพ์ `a`, `d`, `p` + Enter ใน Terminal 1 — หน้าเว็บจะกะพริบแสดงปุ่มที่กด ไฟ LED ตัวนับ และรายการ Event ขึ้นมาทันที!
