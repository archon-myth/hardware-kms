# Hardware-Presence KMS & Cryptographic Signing Appliance

ระบบจำลอง **Hardware Security Module (HSM)** และ **Key Management Service (KMS)** บน **Raspberry Pi 3 Model B+ (ARM64, 1GB RAM)** ที่แยกกุญแจออกจาก App Server อย่างเด็ดขาด เก็บ Master Key ไว้เฉพาะใน **Volatile RAM (`unix.Mlock`)** และบังคับยืนยันตัวตนทางกายภาพ (Physical Presence) ผ่านปุ่มกด GPIO ก่อนอนุมัติคำสั่งที่มีความเสี่ยงสูง

> **เอกสารทั้งหมดในโปรเจกต์มี 2 ไฟล์หลัก (ไม่ซ้ำซ้อน):**
> 1. **`README.md` (ไฟล์นี้):** การตั้งค่าเครื่อง, การสร้าง Cert/Key, และวิธีรันใช้งานจริง **ทั้งกรณีไม่มีปุ่ม (`--mock-gpio=true`) และมีปุ่มจริง (`--mock-gpio=false`)**
> 2. **[docs/DEVELOPMENT_AND_DEMO_GUIDE.md](./docs/DEVELOPMENT_AND_DEMO_GUIDE.md):** คู่มือพัฒนาสำหรับทีม (Interfaces, API Spec, Audit Schema, ผังวงจร GPIO) และสคริปต์สาธิตต่ออาจารย์ (4 Terminal + พิสูจน์ RAM/Swap)

---

## 1. โครงสร้างโปรเจกต์ (เขียนครบทั้ง 5 Layer แล้ว)

```text
hardware-kms/
├── cmd/
│   ├── kms-server/main.go       # ตัวเซิร์ฟเวอร์ KMS หลัก (ประกอบครบทั้ง 5 Layer)
│   ├── mock-client/main.go      # โปรแกรมจำลอง App Server ยิง mTLS API ทดสอบ
│   └── audit-verifier/main.go   # CLI ตรวจสอบความถูกต้องของ Audit Log ย้อนหลัง
├── internal/
│   ├── interfaces.go            # สัญญากลาง (CryptoEngine, HardwareGate, AuditLogger)
│   ├── api/                     # Layer 1: mTLS Gateway, Nonce Cache, Rate Limiter
│   ├── crypto/                  # Layer 2 & 3: mlock, Zeroize, 2-of-3 SSS, AES-GCM, Ed25519, HMAC
│   ├── gpio/                    # Layer 4: mock.go (Terminal) และ pi.go (/dev/gpiochip0)
│   └── audit/                   # Layer 5: Hash-Chained NDJSON Logger + Verifier
├── scripts/gen_certs.sh         # สคริปต์ OpenSSL สร้าง Internal CA, Server Cert, Client Cert
├── certs/                       # เก็บใบรับรอง (อยู่ใน .gitignore)
├── logs/                        # เก็บ logs/audit.ndjson (อยู่ใน .gitignore)
└── docs/                        # เอกสารสเปก PDF และ DEVELOPMENT_AND_DEMO_GUIDE.md
```

---

## 2. การตั้งค่าเริ่มต้น (ทำครั้งเดียว)

### 2.0 ตั้งค่า Wi-Fi และเชื่อมต่อ SSH เข้า Raspberry Pi

- **ค่าเชื่อมต่อเครือข่ายและบัญชีของบอร์ด:**
  - **Wi-Fi SSID:** `NetworkS` | **Password:** `185091100`
  - **Hostname / SSH User:** `admin@kms.local` | **Password:** `adminkms`

1. **ตั้งค่า Wi-Fi บน Raspberry Pi (กรณีเชื่อมต่อใหม่ผ่าน NetworkManager):**
   ```bash
   sudo nmcli dev wifi connect "NetworkS" password "185091100"
   hostname -I   # ดู IP ของ Pi (ใช้แทน kms.local ได้กรณี mDNS ไม่ทำงาน)
   ```
2. **เชื่อมต่อจากโน๊ตบุ๊ค (ต่อ Wi-Fi `NetworkS` วงเดียวกัน) ด้วย PowerShell / Terminal:**
   ```bash
   ssh admin@kms.local
   # พิมพ์ yes หากถามยืนยัน fingerprint แล้วกรอกรหัสผ่าน: adminkms
   ```
   *(หรือเปิดใน VS Code ผ่านส่วนเสริม **Remote - SSH** -> `ssh admin@kms.local` -> รหัส `adminkms` -> Open Folder `/home/admin/hardware-kms`)*

### 2.1 เตรียม Raspberry Pi 3 Model B+ (OS Lite 64-bit)

```bash
# 1. ปิด Swap ถาวร (ป้องกัน Kernel นำกุญแจใน RAM เขียนลง MicroSD)
sudo swapoff -a
sudo systemctl disable dphys-swapfile
free -h   # ต้องเห็น Swap: 0B

# 2. ติดตั้งเครื่องมือพื้นฐานและ Go 1.27.1 (ARM64 ให้ตรงกับ go.mod)
sudo apt update && sudo apt install -y git jq openssl
wget https://go.dev/dl/go1.27.1.linux-arm64.tar.gz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.27.1.linux-arm64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
source ~/.bashrc
go version

# 3. Clone โปรเจกต์ และสร้าง Binary
# (ใช้ https:// หาก Repo เป็น Public หรือตั้งค่า SSH Key บน Pi ก่อนหากใช้ git@github.com)
cd ~
git clone https://github.com/archon-myth/hardware-kms.git
cd ~/hardware-kms
go test -v ./...
go build -o kms-server ./cmd/kms-server
go build -o mock-client ./cmd/mock-client
go build -o audit-verifier ./cmd/audit-verifier
```

### 2.2 สร้างใบรับรอง mTLS และกุญแจตั้งต้น (ทำบน Pi)

```bash
# 1. สร้าง Internal CA, Server Cert (kms.local) และ Client Cert (app-server-01)
bash scripts/gen_certs.sh

# 2. สร้าง Master Key และแบ่งเป็น 2-of-3 Shamir Shares
./kms-server --init-keys
```
> จดค่า **`KMS_KEY_HASH`**, **`Share 1`**, **`Share 2`**, **`Share 3`** เก็บไว้ใช้ตอนเปิดเซิร์ฟเวอร์และตอน Unseal

*(หากต้องการยิง `mock-client` จากโน๊ตบุ๊ค ให้คัดลอกไฟล์ `certs/ca.crt`, `certs/client.crt`, `certs/client.key` จาก Pi มาไว้ในโฟลเดอร์ `certs/` บนโน๊ตบุ๊คด้วย)*

---

## 3. วิธีรันและใช้งาน (เลือกตามอุปกรณ์ที่มี)

### กรณีที่ 1: ยังไม่มีปุ่มกด / ไม่มีบอร์ด Breadboard (`--mock-gpio=true`)

เหมาะสำหรับทดสอบระบบทั้งหมด (mTLS, `mlock`, AES-GCM, Ed25519, Audit Log และ **Live Hardware Monitor**) โดยพิมพ์คีย์บอร์ดแทนการกดปุ่ม:

**1) เปิด KMS Server (บน Pi หรือ Linux/WSL):**
```bash
KMS_KEY_HASH="<วาง_KMS_KEY_HASH>" ./kms-server --mock-gpio=true
```
- **ขณะมีคำขอ Critical (`decrypt` หรือ `sign`) เข้ามา** หน้าจอจะขึ้นถามให้พิมพ์:
  - `a` + Enter = **Approve** (อนุมัติ)
  - `d` + Enter = **Deny** (ปฏิเสธ -> `403 Forbidden`)
  - `p` + Enter = **Panic Zeroize** (ล้างกุญแจใน RAM ทันที -> `SEALED`)
  - ไม่พิมพ์ภายใน 15 วินาที = **Timeout** (`403 Forbidden`)
- **ขณะเครื่องว่าง (IDLE — ยังไม่มีคำขอ):** สามารถพิมพ์ `a` หรือ `d` + Enter เพื่อทดสอบปุ่มกดให้ไฟ/ตัวนับเด้งโชว์บนหน้าเว็บแบบ Real-time ได้ทันที (โดยไม่ค้างไปอนุมัติคำขอถัดไป) และพิมพ์ `p` + Enter เพื่อทดสอบ Panic Zeroize ล้าง RAM ทันทีเหมือนกดปุ่มจริงบน Pi

**รันทดสอบหน้าเว็บบน Windows โดยไม่ต้องเสียบ Raspberry Pi (PowerShell):**
```powershell
# 1. สร้างใบรับรอง mTLS (ทำครั้งเดียว — ต้องตั้ง MSYS_NO_PATHCONV=1 กัน Git Bash แปลง /CN=...)
$env:MSYS_NO_PATHCONV="1"
& "C:\Program Files\Git\bin\bash.exe" scripts/gen_certs.sh

# 2. สร้างชุด Key 2-of-3 (ทำครั้งเดียว แล้วจด KMS_KEY_HASH + Share 1-3 ไว้)
go run ./cmd/kms-server --init-keys

# 3. เปิด Terminal ช่องที่ 1: รัน KMS Server โหมดจำลองปุ่มกด
$env:KMS_KEY_HASH="<วาง_KMS_KEY_HASH>"
go run ./cmd/kms-server --mock-gpio=true

# 4. เปิด Terminal ช่องที่ 2: รันหน้าเว็บ แล้วเปิด http://localhost:8080
go run ./cmd/mock-client --web :8080
```
*(หมายเหตุ: บน Windows ค่า `VmLck` / `OS SWAP` จะเป็น `0` เพราะใช้ stub แทน Linux `unix.Mlock` แต่ระบบ mTLS, Crypto, Audit Log และแผง Live External Hardware Monitor ทำงานจริงครบทุกส่วน)*

---

### กรณีที่ 2: ต่อปุ่มกด + LED + Buzzer บน Raspberry Pi จริง (`--mock-gpio=false`)

ต่อวงจรตามผังขาใน [docs/DEVELOPMENT_AND_DEMO_GUIDE.md](./docs/DEVELOPMENT_AND_DEMO_GUIDE.md) แล้วรันด้วย `sudo` (เพื่อให้เข้าถึง `/dev/gpiochip0` และ `mlock`):

**1) เปิด KMS Server บน Raspberry Pi:**
```bash
sudo KMS_KEY_HASH="<วาง_KMS_KEY_HASH>" ./kms-server --mock-gpio=false
```
- เริ่มต้นเครื่องจะติด **LED แดง (`SEALED`)**
- เมื่อ Unseal สำเร็จจะเปลี่ยนเป็น **LED เขียว (`READY`)**
- เมื่อมีคำขอ Critical เข้ามา **LED เหลืองจะกะพริบ + Buzzer ดัง** 15 วินาที:
  - กดปุ่ม **Approve (`GPIO 17`)** = อนุมัติคำขอ
  - กดปุ่ม **Deny (`GPIO 27`)** = ปฏิเสธคำขอ
  - กดปุ่ม **Deny ค้าง 5 วินาที** = **Panic Zeroize** ล้างกุญแจใน RAM ทันที

---

## 4. การใช้งาน `mock-client` (Web UI, Terminal UI, และคำสั่ง CLI)

### วิธีที่ 1: โหมด Web UI ธีม Terminal (แนะนำที่สุดสำหรับนำเสนอ!)

รันคำสั่งนี้ใน Terminal 3 บน Raspberry Pi:
```bash
./mock-client --web :8080
```
จากนั้นเปิดเบราว์เซอร์ (Chrome / Edge) บนโน๊ตบุ๊คเข้าไปที่:
- **`http://kms.local:8080`** *(หรือ `http://<IP_ของ_Pi>:8080`)*

หน้าเว็บมีปุ่มครบทุกขั้นตอน (`STEP 1` Unseal 2-of-3, `STEP 2` เข้ารหัส/ถอดรหัสข้อความจริงด้วย AES-256-GCM, `STEP 3` Sign / Blind Index / Replay Attack) พร้อม Sticky Status Bar (`SEALED`/`READY` + ป้ายกะพริบรอกดปุ่ม), **แผง Live External Hardware Monitor (SSE Real-time)** แสดงสถานะไฟ LED แดง/เหลือง/เขียว, Buzzer และปุ่มกดภายนอก (`GPIO 17` Approve / `GPIO 27` Deny & Panic) ทันทีที่กดทั้งตอนว่างและตอนรออนุมัติ รวมถึงกล่อง Audit Ledger และ Terminal Console Log สดด้านล่าง

### วิธีที่ 2: โหมด Terminal UI (ใช้งานผ่าน SSH ไม่ต้องเปิดเบราว์เซอร์)

พิมพ์คำสั่งเดียว (บน Pi ใช้ `https://localhost:8443` หรือค่าเริ่มต้นได้เลย):
```bash
./mock-client
```
หน้าจอจะขึ้นเมนู **`[0-8]`** ให้เลือกกดได้เลย:
- **`[1]`** เช็กสถานะเครื่อง (`SEALED` / `READY`)
- **`[2]`** ปลดล็อกเครื่องด้วย Key 2-of-3 (วาง `Share 1`, `Share 2` ทีละบรรทัด)
- **`[3]` เข้ารหัสข้อความ (Envelope Encryption):** พิมพ์ข้อความลับ (เช่น `"โอนเงิน 50000 บาท"`) -> ขอ DEK จาก Pi มาเข้ารหัสข้อความให้เป็น `Ciphertext` + `Encrypted DEK` และจำค่าไว้ให้อัตโนมัติ
- **`[4]` ถอดรหัสข้อความ (Critical):** ส่ง `Encrypted DEK` ไปขอถอด -> **กดปุ่ม Approve (`GPIO 17`) หรือพิมพ์ `a` ใน Terminal 1** -> ถอดรหัสกลับมาเป็นข้อความเดิมเป๊ะๆ
- **`[5]`** เซ็นลายมือชื่อดิจิทัล (Ed25519 Sign — รอปุ่ม Approve/Deny)
- **`[6]`** สร้าง Blind Index (HMAC-SHA256)
- **`[7]`** ทดสอบ Replay Attack (ยิง Nonce เดิมซ้ำ -> ครั้งที่ 2 โดน `403 Forbidden`)
- **`[8]`** ล็อกเครื่อง / ล้าง RAM (`Seal & Zeroize`)

### วิธีที่ 3: โหมดคำสั่ง CLI (`--action`)

```bash
./mock-client --addr https://localhost:8443 --action health
./mock-client --addr https://localhost:8443 --action unseal --shares "<Share_1>,<Share_3>"
./mock-client --addr https://localhost:8443 --action dek
./mock-client --addr https://localhost:8443 --action decrypt --encrypted-dek "<encrypted_dek>" --context "tx=99182"
./mock-client --addr https://localhost:8443 --action sign --payload "tx=99182" --context "approve-tx"
./mock-client --addr https://localhost:8443 --action replay
```

### ตรวจความถูกต้องของ Audit Log (Offline CLI Verifier)

```bash
./audit-verifier --file logs/audit.ndjson
# หากต้องการตรวจ Ed25519 signature ด้วย ให้ใส่ --pubkey "<public_key_base64>"
```

---

## 5. การแก้ปัญหาที่พบบ่อย (Troubleshooting จากหน้างานจริง)

| อาการ / ข้อผิดพลาดที่เจอ | สาเหตุ | วิธีแก้ไข |
| :--- | :--- | :--- |
| `Unit dphys-swapfile.service does not exist` | Raspberry Pi OS รุ่นใหม่บางเวอร์ชันไม่ได้ใช้ `dphys-swapfile` | เช็กด้วย `free -h` และ `swapon --show` — ถ้าขึ้น `Swap: 0B` แปลว่าปิด Swap สำเร็จแล้ว |
| `go test -v ./...` ค้างหรือช้ามากบน Pi 3 | Pi 3 มี RAM ~905MB และปิด Swap ทำให้คอมไพล์ 4 package พร้อมกันอืด | ใช้ `go test -p 1 -v ./...` (คอมไพล์ทีละ 1 package) และรอ ~30–60 วิในครั้งแรก |
| `An Application Control policy has blocked this file` (บน Windows) | นโยบาย Smart App Control ของ Windows บล็อก `link.exe` และไฟล์ `.exe` ที่ไม่ได้เซ็นชื่อ | ให้รัน `go test`, `go build`, และ `./mock-client` ใน **Terminal ที่ SSH เข้า Raspberry Pi** แทน (หรือใช้ `curl` ใน Git Bash) |
| `curl.exe` บน PowerShell ฟ้อง `schannel: Failed to import cert file ... 0x80092002` | `curl.exe` ของ Windows ใช้ Schannel ไม่รองรับไฟล์ `.crt` + `.key` แยกกัน | ใช้ `./mock-client` บน Pi/Linux หรือใช้ `curl` ใน **Git Bash** (OpenSSL) |
| `dial tcp: lookup kms.local: no such host` | รัน `./mock-client` บนตัว Pi เองแล้วเครื่องหาชื่อ mDNS `kms.local` ไม่เจอ | เปลี่ยนเป็น `--addr https://localhost:8443` (หรือเพิ่ม IP จริงของ Pi ใน `scripts/gen_certs.sh` แล้วสร้าง cert ใหม่) |
| รัน `./mock-client` แล้วเงียบไม่มีอะไรขึ้น | เผลอกด `Ctrl+C` ระหว่าง `go build` ทำให้ได้ไฟล์ขนาด `0 bytes` (เช็กด้วย `ls -lh mock-client`) | สั่ง `go build -v -o mock-client ./cmd/mock-client` ใหม่แล้วรอจนเสร็จ |
| โฟลเดอร์ `cmd/` หายตอน `git clone` | ใน `.gitignore` เขียนชื่อ binary โดยไม่มี `/` นำหน้า (`kms-server` แทนที่จะเป็น `/kms-server`) | ใช้ `/kms-server`, `/mock-client`, `/audit-verifier` ใน `.gitignore` (แก้ไขแล้วใน `main`) |

