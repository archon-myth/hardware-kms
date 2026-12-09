# คู่มือการตั้งค่าและการทำงานร่วมกันของทีม (Team Setup & Step-by-Step Workflow)

> **โปรเจกต์:** Hardware-Presence KMS & Cryptographic Signing Appliance  
> **Target Hardware:** Raspberry Pi 3 Model B+ (ARM64, 1GB RAM, Raspberry Pi OS Lite 64-bit)  
> **Repository:** `git@github.com:archon-myth/hardware-kms.git`  
> **Module:** `hardware-kms` (`go.mod`)

---

## 1. โครงสร้างโปรเจกต์และการแบ่งหน้าที่ 4 คน

```text
hardware-kms/
├── cmd/
│   ├── kms-server/        # จุดรันหลักของตัว KMS (ประกอบทุก Layer เข้าด้วยกัน)
│   ├── audit-verifier/    # CLI สำหรับตรวจความถูกต้องของ Log ย้อนหลัง (คนที่ 4)
│   └── mock-client/       # โปรแกรมจำลอง App Server ยิง API ทดสอบ (คนที่ 3)
├── internal/
│   ├── interfaces.go      # สัญญากลาง (CryptoEngine, HardwareGate, AuditLogger)
│   ├── crypto/            # Layer 2 & 3: RAM/mlock, Unseal, AES-GCM, Ed25519, HMAC (คนที่ 1)
│   ├── gpio/              # Layer 4: MockHardwareGate (mock.go) & Pi GPIO (pi.go) (คนที่ 2)
│   ├── api/               # Layer 1: mTLS Gateway, Rate Limit, Nonce Check (คนที่ 3)
│   └── audit/             # Layer 5: Hash-Chained NDJSON Logger (คนที่ 4)
├── certs/                 # เก็บ CA, Server Cert, Client Cert (ถูก ignore ใน .gitignore)
├── logs/                  # เก็บไฟล์ audit.ndjson (ถูก ignore ใน .gitignore)
├── scripts/               # สคริปต์สร้าง Cert (OpenSSL) และสคริปต์ช่วย Build/Test
├── docs/                  # เอกสารสเปก, ARCHITECTURE_BLUEPRINT.md และคู่มือนี้
├── .gitignore
└── go.mod
```

### ตารางแบ่งงานและ Git Branch ประจำตำแหน่ง

| คนที่ | ตำแหน่ง / สายงาน | Branch | ขอบเขตงานเทคนิค | ขอบเขตเอกสาร & นำเสนอ |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Security & Crypto Core + Architect** | `feat/crypto-core` | Layer 2 & 3 (`internal/crypto/`), `interfaces.go`, `mock.go`, `mlock`, `Zeroize()`, 2-of-3 SSS, AES-256-GCM, Ed25519, HMAC-SHA256 | บทที่ 1–2 (Threat Model, Applied Cryptography, Volatile RAM & Unseal) |
| **2** | **Embedded & Hardware (GPIO)** | `feat/gpio-hardware` | Layer 4 (`internal/gpio/pi.go`): ต่อวงจร 3.3V บน Breadboard + คุม `/dev/gpiochip0` ด้วย `go-gpiocdev` (Debounce 50ms, Timeout 15s, Panic 5s) | บทที่ 3 (การออกแบบวงจร, Pinout 40-pin, ตัวต้านทาน 220–330Ω) และกดปุ่มสาธิต |
| **3** | **Network & Transport Security (mTLS)** | `feat/mtls-api` | Layer 1 (`internal/api/`, `cmd/mock-client/`, `scripts/`): Internal CA, Server/Client Cert, mTLS Handshake, Nonce Replay Check, Rate Limit | บทที่ 3–4 (PKI/mTLS, API Flow, ผล Security Test Cases) |
| **4** | **Audit, Verification & Doc Lead** | `feat/audit-log` | Layer 5 (`internal/audit/`, `cmd/audit-verifier/`): Append-only `audit.ndjson` + SHA-256 Hash Chain + Offline CLI Verifier | รวบรวมผลการทดสอบทั้งหมดและปิดเล่มรายงานหลัก |

---

## 2. ขั้นตอนเตรียม Raspberry Pi 3 Model B+ (สำหรับระบบปฏิบัติการและความปลอดภัย)

ทำครั้งเดียวบน Raspberry Pi OS Lite (64-bit) เพื่อให้พร้อมรัน KMS และสงวน RAM 1GB:

### ขั้นตอนที่ 2.1 ปิด Swap ถาวร (สำคัญมากสำหรับ Layer 2)
ป้องกัน Linux Kernel นำข้อมูล Master Key ใน RAM เขียนลง MicroSD Card:

```bash
sudo swapoff -a
sudo systemctl disable dphys-swapfile
# ตรวจสอบว่า Swap เป็น 0 ทั้งหมด
free -h
```

### ขั้นตอนที่ 2.2 ติดตั้ง Go (ARM64) และเครื่องมือพื้นฐาน

```bash
sudo apt update && sudo apt install -y git jq openssl
# ติดตั้ง Go เวอร์ชันล่าสุดสำหรับ linux-arm64 (ตัวอย่าง 1.23+)
wget https://go.dev/dl/go1.23.6.linux-arm64.tar.gz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.23.6.linux-arm64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
source ~/.bashrc
go version
```

### ขั้นตอนที่ 2.3 Clone โปรเจกต์ลงใน `/home/admin/hardware-kms`

```bash
cd ~
git clone git@github.com:archon-myth/hardware-kms.git
cd ~/hardware-kms
go mod tidy
```

---

## 3. ขั้นตอนเชื่อมต่อ VS Code ผ่าน Remote - SSH

เมื่อเตรียมบอร์ดเสร็จแล้ว สามารถเขียนและรันโค้ดบน Raspberry Pi จากโน๊ตบุ๊คได้ดังนี้:

1. **ติดตั้งส่วนเสริม Remote - SSH บน VS Code (ทำครั้งเดียว):**
   - เปิด VS Code บนโน๊ตบุ๊ค (ต่อ Wi-Fi วงเดียวกับ Pi)
   - กด `Ctrl + Shift + X` ค้นหา `Remote - SSH` (โดย Microsoft) แล้วกด **Install**
   - *Verification:* มุมซ้ายล่างของ VS Code จะมีปุ่มสีฟ้าสัญลักษณ์ `><`

2. **เพิ่มข้อมูลและเชื่อมต่อกับ Raspberry Pi:**
   - คลิกปุ่ม `><` มุมซ้ายล่าง -> เลือก **Connect to Host...** -> **+ Add New SSH Host...**
   - พิมพ์ `ssh admin@kms.local` แล้วกด Enter
   - เลือกบันทึกในไฟล์ config ตัวแรก (`C:\Users\<ชื่อผู้ใช้>\.ssh\config`) แล้วกด **Connect**
   - เลือก **Linux** เมื่อถาม OS ปลายทาง และกรอกรหัสผ่านของ `admin`
   - *Verification:* แถบมุมซ้ายล่างเปลี่ยนเป็น `SSH: kms.local`

3. **เปิดโฟลเดอร์โปรเจกต์:**
   - กดแถบ **Explorer** -> **Open Folder** -> เลือก `/home/admin/hardware-kms` -> กด **OK**
   - *Verification:* เห็นไฟล์ `go.mod`, `internal/`, `docs/` และกด ``Ctrl + ~`` เพื่อเปิด Terminal บน Raspberry Pi ได้ทันที

### ข้อควรระวังสำหรับ RAM 1GB ขณะใช้ VS Code
- **ลงเฉพาะ Extension ที่จำเป็น:** บนฝั่ง `SSH: kms.local` ให้ลงเฉพาะ **Go** (โดย Go Team at Google) เพื่อไม่ให้ Language Server อื่นกิน RAM
- **เปิดดู Log ใน Terminal แยก:** ตอนรันระบบและดู Log แบบ Real-time (`tail -f logs/audit.ndjson | jq .`) แนะนำให้เปิด PowerShell/Terminal แยกต่างหากนอก VS Code จะลื่นและประหยัด RAM กว่า

---

## 4. ขั้นตอนพัฒนาแบบขนาน (Git Workflow & Local Development)

### ขั้นตอนที่ 4.1 สำหรับสมาชิกทุกคน (เริ่มต้นงานบน Branch ตัวเอง)

```bash
git clone git@github.com:archon-myth/hardware-kms.git
cd hardware-kms
git checkout -b feat/<ชื่อส่วนงานของคุณ>
```

> **กติกาสำคัญ:** อ่าน [ARCHITECTURE_BLUEPRINT.md](./ARCHITECTURE_BLUEPRINT.md) และใช้ Interface จาก `internal/interfaces.go` เท่านั้น ห้ามแก้ Signature ใน `internal/interfaces.go` โดยพลการโดยไม่ตกลงกับทีม

### ขั้นตอนที่ 4.2 การทดสอบบนโน๊ตบุ๊คโดยไม่ต้องมีบอร์ด Pi (คนที่ 1, 3, 4)
- ใช้ `gpio.NewMockHardwareGate(os.Stdin, os.Stdout)` แทนวงจร GPIO จริง:
  - พิมพ์ `a` + Enter = กดปุ่ม **Approve** (GPIO 17)
  - พิมพ์ `d` + Enter = กดปุ่ม **Deny** (GPIO 27)
  - พิมพ์ `p` + Enter = กดปุ่ม **Panic Zeroize** (กดค้าง 5 วินาที)
- สั่งรัน Unit Test:
  ```bash
  go test -v ./...
  ```

### ขั้นตอนที่ 4.3 การ Cross-Compile จาก Windows/Mac เพื่อส่งไปรันบน Raspberry Pi 3 (ARM64)

บน PowerShell (Windows):
```powershell
$env:GOOS="linux"
$env:GOARCH="arm64"
$env:CGO_ENABLED="0"
go build -o kms-server ./cmd/kms-server
```

บน Linux / macOS:
```bash
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o kms-server ./cmd/kms-server
```

---

## 5. แผนการรวมระบบและทดสอบ (Integration Milestones)

### เฟส 1: พัฒนาและทดสอบแยกส่วน (Parallel Development)
- **คนที่ 1:** `internal/crypto` ผ่าน `go test` ครบ (Unseal 2-of-3, AES-GCM, Ed25519, HMAC-SHA256, Panic Zeroize 3 ครั้ง)
- **คนที่ 2:** ต่อวงจร LED 3 สี + ปุ่ม 2 ปุ่ม + Buzzer ครบ 6 ขา และทดสอบ `go-gpiocdev` บน Pi ผ่าน
- **คนที่ 3:** สร้าง `scripts/gen_certs.sh` ออก CA, Server Cert, Client Cert และทดสอบ mTLS Handshake ผ่าน
- **คนที่ 4:** เขียน `AuditLogger` และ `audit-verifier` พร้อมทดสอบตรวจจับการแก้ไฟล์ `audit.ndjson` แม้เพียง 1 ตัวอักษร

### เฟส 2: รวมร่างบน Raspberry Pi (System Integration)
1. Merge ทุก branch (`feat/*`) เข้า `main` บน GitHub แล้ว `git pull` ลงใน `/home/admin/hardware-kms` บน Raspberry Pi
2. สลับการฉีด Dependency ใน `cmd/kms-server` จาก `MockHardwareGate` เป็น `PiHardwareGate` (`/dev/gpiochip0`)
3. รัน `kms-server` (ต้องมีสิทธิ์เข้าถึง `/dev/gpiochip0` และ `CAP_IPC_LOCK` หรือ `sudo` สำหรับ `mlock`)

### เฟส 3: ทดสอบตาม Threat Model (Security Verification & Demo)
1. **App Server Compromise:** ยิง `POST /v1/keys/dek` ได้เฉพาะ `Encrypted DEK` + `Plaintext DEK` ชั่วคราว; Master Key ไม่เคยออกจาก RAM ของ Pi
2. **Automated Mass Exfiltration:** ยิง `POST /v1/keys/decrypt` -> ไฟเหลืองกะพริบ + Buzzer ดัง -> ไม่กดปุ่มภายใน 15 วินาที -> ระบบตัดเป็น `403 Forbidden` และไฟแดงติด
3. **Unauthorized / Replay Attack:** ยิง API โดยไม่แนบ Client Cert -> ถูกตัดที่ TLS Handshake; ส่ง Nonce ซ้ำ -> ถูกปฏิเสธและบันทึก `AUTH_FAILED`
4. **Physical Theft / Panic Zeroize:** กดปุ่ม Panic ค้าง 5 วินาที หรือใส่ Key Share ผิดครบ 3 ครั้ง -> `Zeroize()` ล้าง RAM ด้วย `0x00` และกลับเป็น `SEALED`
5. **Audit Forensics:** แอบแก้ไขข้อความ 1 ตัวอักษรใน `logs/audit.ndjson` แล้วรัน `./audit-verifier` -> ต้องตรวจพบ Hash Chain ขาดและชี้บรรทัดที่ถูกดัดแปลงได้ทันที
