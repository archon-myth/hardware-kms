# สคริปต์นำเสนอและทดสอบระบบ 10 นาที (รวมถาม-ตอบ) — แบ่ง 4 คนบน Notebook 1 เครื่อง

เอกสารนี้จัดทำขึ้นสำหรับนำเสนอโครงงาน **Hardware-Presence KMS & Cryptographic Signing Appliance** ภายในเวลา **10 นาที (สาธิต 7.5–8 นาที + ถาม-ตอบ 2–2.5 นาที)** โดยใช้ **Notebook 1 เครื่อง + Raspberry Pi 1 เครื่อง**

---

## 1. ลำดับการรันและเปิดระบบก่อนเริ่มนำเสนอ (ทำเรียงตามขั้น 1 -> 5)

> **โครงสร้างที่ทีมใช้ (Split-Host):**
> - **บน Raspberry Pi:** รันเฉพาะ **`kms-server` (`:8443`)** เก็บ Master Key ใน RAM และ Audit Log (`logs/audit.ndjson`)
> - **บน Notebook:** รัน Web App ทั้ง 2 ตัว (**`:8080` Admin Console** และ **`:8090` Clinic EMR**) พร้อมฐานข้อมูล SQLite (`data/clinic.db`, `data/encrypted.db`)
> - **หลักการ:** ต้องเปิด **`kms-server` บน Pi ก่อน** เพื่อให้มี PID สำหรับ Terminal 2, มี `logs/audit.ndjson` สำหรับ Terminal 4, และพร้อมรับ mTLS จากเว็บ `:8080` / `:8090` บน Notebook

### ขั้นที่ 1: Terminal 1 (SSH -> Raspberry Pi) — ล้าง Audit Log เก่า & เปิด `kms-server`
```bash
ssh admin@kms.local
cd ~/hardware-kms

# 1. ล้าง Audit Log เก่าบน Pi (ให้เริ่ม seq=1 ใหม่ — ใช้ sudo เพราะไฟล์สร้างโดย root)
sudo rm -f logs/audit.ndjson

# 2. (เลือกทำ) ถ้าต้องการปิด Swap ล่วงหน้าเลยให้รัน:
#    sudo swapoff -a
#    *แต่ถ้าอยากโชว์ "ปิด Swap สดต่อหน้าอาจารย์" ให้ข้ามคำสั่งนี้ไปก่อน แล้วค่อยสั่งตอนคนที่ 1 พูด*

# 3. เปิด KMS Server (ใช้ --mock-gpio=false เมื่อต่อปุ่ม/LED จริง, หรือ true ถ้าไม่มีบอร์ด)
sudo KMS_KEY_HASH="<วาง_KMS_KEY_HASH>" ./kms-server --mock-gpio=false
```
- **เช็กผล:** ขึ้น `mTLS Server listening on :8443 (state=SEALED, ...)` และบนบอร์ด **LED แดงติด**

### ขั้นที่ 2: Terminal 2 (SSH -> Raspberry Pi) — เปิด Monitor ดู RAM (`VmLck`) และ Swap
*(ต้องรันหลังขั้นที่ 1 เพื่อให้ `pgrep kms-server` หา PID เจอ)*
```bash
ssh admin@kms.local
watch -n 1 'free -h | grep -i swap; echo "---"; grep -E "VmRSS|VmLck" /proc/$(pgrep kms-server)/status'
```
- **เช็กผล:** เห็น `Swap: ...` (ถ้ายังไม่ปิดจะเห็น ~904Mi / ถ้าปิดแล้วจะเห็น `0B`) และ `VmLck: 0 kB`

### ขั้นที่ 3: Terminal 4 (SSH -> Raspberry Pi) — เปิดดู Audit Log สด
```bash
ssh admin@kms.local
cd ~/hardware-kms
sudo tail -f logs/audit.ndjson | jq .
```
- **เช็กผล:** เห็น Record แรก `"seq": 1, "action": "BOOT", "status": "SEALED"` ขึ้นมาทันที

### ขั้นที่ 4: Terminal 3 (บน Notebook — PowerShell) — ล้าง DB เก่า & เปิดเว็บ `:8080` และ `:8090`
*(เช็กว่ามี `certs/ca.crt`, `certs/client.crt`, `certs/client.key` อยู่ในโฟลเดอร์ `certs/` บน Notebook แล้ว)*

- **PowerShell แท็บ 3A — ล้าง DB เก่า และเปิด KMS Admin Console (`:8080`):**
  ```powershell
  cd A:\SUT-CPE29\OS\hardware-kms
  Remove-Item -Force -ErrorAction SilentlyContinue data\clinic.db*, data\encrypted.db*
  .\scripts\start_app_server.ps1 -KmsAddr "https://kms.local:8443"
  ```
- **PowerShell แท็บ 3B — เปิด Clinic EMR Web App (`:8090`):**
  ```powershell
  cd A:\SUT-CPE29\OS\hardware-kms
  .\scripts\start_clinic_app.ps1 -KmsAddr "https://kms.local:8443"
  ```
- **วิธีปิดเว็บ `:8080` และ `:8090` บน Notebook (กรณี `Ctrl + C` ไม่ทำงาน):**
  ```powershell
  Stop-Process -Name mock-client, clinic-app -Force -ErrorAction SilentlyContinue
  ```
*(กรณีฉุกเฉินหาก Notebook โดนบล็อก `.exe` สามารถย้ายไปรัน `./mock-client --addr https://localhost:8443 --web :8080 &` และ `./clinic-app --addr https://localhost:8443 --listen :8090` บน Pi แทนได้)*

### ขั้นที่ 5: Browser (บน Notebook) — เปิด `:8080` ก่อน แล้วค่อยเปิด `:8090`
1. **เปิดแท็บที่ 1 (`http://localhost:8080`) ก่อนเสมอ:**
   - ใช้เช็กก่อนพูดได้เลยว่า:
     - สถานะเป็น **`SEALED`** (สีแดง) และโหมดการเชื่อมต่อแสดงเป็น **Split-Host** (Notebook -> `kms.local:8443`)
     - ค่า **`OS SWAP`** แสดงสถานะ Swap ปัจจุบัน (ถ้ายังเปิดอยู่จะเห็นเตือนสีแดง -> พอคนที่ 1 สั่ง `sudo swapoff -a` ใน Terminal 2 บนหน้าเว็บจะเปลี่ยนเป็นสีเขียว `0 kB (DISABLED / SAFE)` ทันที)
     - ค่า **`VmLck`** เป็น `0 kB`
     - แถบ **`SSE: LIVE`** เชื่อมต่อแล้ว และกล่อง Audit Ledger มี `BOOT`
2. **เปิดแท็บที่ 2 (`http://localhost:8090`) รอไว้:**
   - เช็กว่าหน้า Clinic EMR เชื่อมต่อ KMS Vault (`SEALED`) ได้ปกติ พร้อมใช้งานในคิวของคนที่ 3

> **ทริคเล็กๆ ตอนคนที่ 1 โชว์ปิด Swap:** เปิดหน้า `:8080` ไว้คู่กับ Terminal 2 แล้วให้คนที่ 1 พิมพ์ `sudo swapoff -a` (ในแท็บ SSH ของ Pi) อาจารย์จะเห็นทั้ง `free -h` ใน Terminal 2 เหลือ `0B` และช่อง `OS SWAP` บนเว็บ `:8080` เปลี่ยนเป็นสีเขียวพร้อมกัน!

---

## 2. ตารางแบ่งเวลา 10 นาที (Timebox Plan)

| ช่วงเวลา | ระยะเวลา | ผู้รับผิดชอบ | หัวข้อหลัก |
| :---: | :---: | :---: | :--- |
| **0:00 – 2:00** | 2.0 นาที | **คนที่ 1** | ภาพรวม 5 Layers, OS Swap `0B`, Sealed-on-Boot, Unseal 2-of-3 & `VmLck` |
| **2:00 – 3:30** | 1.5 นาที | **คนที่ 2** | Physical Presence & Live External Hardware Monitor (SSE Read-Only) |
| **3:30 – 5:30** | 2.0 นาที | **คนที่ 3** | Clinic EMR (`:8090`): Routine (DEK + Blind Index) vs Critical (Decrypt + Ed25519 Sign) |
| **5:30 – 7:30** | 2.0 นาที | **คนที่ 4** | Security Attacks (No Cert, Replay, 3x Bad Unseal), Panic 5 วิ & Audit Verifier |
| **7:30 – 10:00** | 2.5 นาที | **ทุกคน** | **Q&A ตอบคำถามอาจารย์** |

---

## 3. บทพูดและลำดับการกดทดสอบ (เรียงตามคน)

### คนที่ 1: สถาปัตยกรรมระบบ, OS Memory Protection & Unseal (0:00 – 2:00)
- **หน้าจอที่คุม:** **Terminal 1**, **Terminal 2**, **Browser `:8080` (Admin Console)**, **Browser `:8090` (จังหวะทดสอบ 409)**
- **ขั้นตอน + สิ่งที่พูด:**
  1. *(0:00–0:40)* **แนะนำระบบ:** โปรเจกต์นี้จำลอง HSM บน Raspberry Pi แยกกุญแจออกจาก App Server ผ่าน **mTLS (`:8443`)** แบ่งเป็น 5 Layers โดยเก็บ Master Key ใน **Volatile RAM เท่านั้น** ไม่เขียนลง MicroSD และบังคับกดปุ่มจริงบนบอร์ดก่อนทำคำสั่งเสี่ยงสูง
  2. *(0:40–1:05)* **โชว์ OS Swap & Sealed-on-Boot:**
     - ชี้ **Terminal 2** และการ์ด **`OS Swap Protection`** บนหน้า `:8080`: *"เราปิด Swap ของ Linux Kernel (`Swap: 0B`) เพื่อป้องกัน Kernel ย้ายหน้าหน่วยความจำของกุญแจลง SD Card"*
     - ชี้ **บอร์ด Pi & Terminal 1**: *"ตอนบูตเครื่องจะอยู่ในสถานะ `SEALED` (LED แดงติด)"*
     - กดปุ่ม **`ทดสอบ Replay Attack`** ในแท็บ **`2. ทดสอบความปลอดภัย (Security Lab)`** ของ `:8080` (หรือลองบันทึกใน `:8090`) -> โชว์ **`HTTP 409` (`kms: engine is sealed`)** เพื่อพิสูจน์ว่าไม่มีกุญแจค้างบนเครื่อง
  3. *(1:05–2:00)* **Unseal ด้วย 2-of-3 Shamir:**
     - กลับไปแท็บ **`1. ปลดล็อกระบบ (2-of-3 Unseal)`** บน `:8080` วาง `Share 1` + `Share 3` แล้วกด **`Unseal เครื่อง (เปิดใช้งาน)`**
     - ชี้ 3 จุดทันที:
       - หน้าเว็บ `:8080` & บอร์ด Pi: เปลี่ยนเป็น **`READY`** (**LED เขียวติด**)
       - **Terminal 2 & การ์ด RAM บน `:8080`:** ค่า **`VmLck` เพิ่มขึ้นทันที** (*"พิสูจน์ว่าเราเรียก `unix.Mlock` ล็อกหน้า RAM ของ Master Key, Pepper Key และ Ed25519 Key ไว้จริง"*)
       - **Terminal 4 & กล่อง `Hash-Chained Audit Ledger`:** ขึ้น Record `UNSEAL`

---

### คนที่ 2: Physical Presence & Live GPIO Monitor (2:00 – 3:30)
- **หน้าจอที่คุม:** **บอร์ดปุ่มกด Raspberry Pi** + **Browser `:8080` (แผง Live External Hardware Monitor)**
- **ขั้นตอน + สิ่งที่พูด:**
  1. *(2:00–2:50)* **โชว์ Live Hardware Monitor (SSE):**
     - กดปุ่ม **Approve (`GPIO 17`)** และ **Deny (`GPIO 27`)** บนบอร์ดตอนเครื่องว่าง
     - ชี้แผง **Live Hardware Monitor** บน `:8080`: *"สถานะปุ่มกด ไฟ LED และตัวนับเด้งขึ้นหน้าเว็บแบบ Real-time ผ่าน Server-Sent Events (SSE) โดย Endpoint นี้เป็น **Read-Only** ไม่มีปุ่มสั่ง Approve จากหน้าเว็บ แฮกเกอร์ที่ยึด App Server จึงกดอนุมัติแทนคนไม่ได้ และตัวรับ GPIO จะ drain event ตอนว่างทิ้ง เพื่อไม่ให้ค้างไปอนุมัติคำขอในอนาคต"*
  2. *(2:50–3:30)* **อธิบายกติกา Physical Presence:**
     - *"คำสั่ง Routine อย่างสร้าง DEK หรือ Blind Index จะผ่านอัตโนมัติ แต่คำสั่ง Critical อย่าง Decrypt หรือ Sign บอร์ดจะกะพริบ **LED เหลือง 15 วินาที** รอผมกดปุ่มยืนยันจริงครับ"*
     - *(เตรียมมือที่ปุ่มบนบอร์ด รอรับคิวจากคนที่ 3)*

---

### คนที่ 3: App Server, ฐานข้อมูลเข้ารหัส (SQLite) & Clinic EMR Workflow (3:30 – 5:30)
- **หน้าจอที่คุม:** **Terminal 3** + **Browser `:8090` (Clinic EMR Web App)**
- **ขั้นตอน + สิ่งที่พูด:**
  1. *(3:30–4:15)* **Routine Ops — บันทึกเวชระเบียน & โชว์ฐานข้อมูล SQLite (`data/clinic.db`):**
     - สลับไปแท็บ **Clinic EMR (`http://localhost:8090`)** แท็บ **`1. บันทึกการรักษา (New Visit)`** -> กด **`เติมตัวอย่างผู้ป่วยถัดไป`** แล้วกด **`บันทึกการรักษา (เข้ารหัสลง SQLite)`**
     - **วิธีโชว์ฐานข้อมูลให้อาจารย์ดู:** ชี้ที่กล่องตัวอย่างข้อมูลด้านขวา (และแถบ `Clinic SQLite DB: data/clinic.db` ด้านบน) ให้เห็นว่าในตาราง `medical_records` บน Notebook เก็บเฉพาะ **`blind_index`**, **`encrypted_dek`**, และ **`ciphertext`** (ไม่มีชื่อผู้ป่วย, เลข HN, หรือผลวินิจฉัยแบบ plaintext หลุดอยู่ใน DB เลย)
       - *(เสริมกรณีอาจารย์ขอดูไฟล์ SQLite ดิบ: คลิกเปิดไฟล์ `data/clinic.db` ใน **VS Code (SQLite Viewer ในโปรไฟล์ `OS-PJ`)** เพื่อโชว์ตาราง `medical_records` และ `medical_certificates` ได้เลย หรือรันใน PowerShell: `python -c "import sqlite3; print(sqlite3.connect('data/clinic.db').execute('SELECT id, substr(blind_index,1,16), substr(encrypted_dek,1,18), substr(ciphertext,1,18) FROM medical_records').fetchall())"`)*
     - เปลี่ยนไปแท็บ **`2. ค้นหาประวัติผู้ป่วย (Patient History)`** พิมพ์เลข **HN** แล้วกด **`ค้นหาด้วย Blind Index`** -> เจอ Record ทันทีผ่าน HMAC-SHA256 Blind Index โดยไม่ต้องกดปุ่มและไม่ต้องถอดรหัสทั้งตาราง
  2. *(4:15–5:00)* **Critical Ops 1 — ถอดรหัสดูประวัติ (Approve):**
     - กดปุ่ม **`เปิดอ่าน (กดปุ่ม Pi)`** ที่แถวผู้ป่วย -> หน้าเว็บค้างรอ + บอร์ด Pi **LED เหลืองกะพริบ**
     - **คนที่ 2 กดปุ่ม Approve (`GPIO 17`)** -> ข้อมูลผู้ป่วยถูกถอดรหัสกลับมาแสดงทันที + Terminal 4 ขึ้น `PHYSICAL_APPROVE`
  3. *(5:00–5:30)* **Critical Ops 2 — ออกใบรับรองแพทย์ (Ed25519 Sign + Verify):**
     - กด **`ออกใบรับรองแพทย์จากเคสนี้`** (หรือไปแท็บ **`3. ใบรับรองแพทย์ (Medical Certificates)`**) แล้วกด **`ออกใบรับรองแพทย์ & เซ็นรับรอง (กดปุ่ม Pi)`** -> **คนที่ 2 กด Approve**
     - กด **`ดู / ตรวจสอบ`** ในรายการใบรับรอง -> กด **`ตรวจสอบลายเซ็น Ed25519 (Verify)`** ขึ้นสีเขียว `VALID` (ลองแก้ตัวอักษรในใบรับรองแล้วกด Verify ซ้ำให้เห็น `INVALID` เพื่อพิสูจน์การกันปลอมแปลง)
     - *(ถ้าเวลาเหลือพอ กดออกใบรับรองอีกรอบแล้วให้ **คนที่ 2 กด Deny (`GPIO 27`)** 1 ครั้ง -> โชว์ `HTTP 403 Forbidden` และ `PHYSICAL_DENY`)*

---

### คนที่ 4: Security Attacks, Panic Zeroize & Audit Verification (5:30 – 7:30)
- **หน้าจอที่คุม:** **Terminal 4**, **Browser `:8080` (แท็บ `2. ทดสอบความปลอดภัย (Security Lab)`)**, **ปุ่ม Panic บนบอร์ด**
- **ขั้นตอน + สิ่งที่พูด:**
  1. *(5:30–6:15)* **ทดสอบการโจมตี 3 รูปแบบ (บนแท็บ `2. ทดสอบความปลอดภัย (Security Lab)` ของ `:8080`):**
     - กด **`ทดสอบยิงโดยไม่มี Client Cert`:** โดนตัดตั้งแต่ระดับ TLS Handshake (`certificate required`)
     - กด **`ทดสอบ Replay Attack`:** ยิง Nonce เดิมซ้ำครั้งที่ 2 -> โดน **`403 Forbidden (replay detected)`** + LED แดง Alert กะพริบ
     - กลับแท็บ `1.` กด **`Seal & Zeroize RAM`** ก่อน แล้วกลับมาแท็บ `2.` กด **`ทดสอบส่ง Share ผิด 3 ครั้ง`:** รอบที่ 3 เกิด **`panic zeroization triggered`**
  2. *(6:15–6:50)* **Panic Zeroize & Physical Theft:**
     - Unseal กลับมา `READY` (ให้เห็น `VmLck` กลับมาใน Terminal 2) แล้วกดปุ่ม **Deny (`GPIO 27`) ค้าง 5 วินาที**
     - ชี้ **Terminal 1 & Terminal 2:** ระบบเขียน `0x00` ทับกุญแจใน RAM (`runtime.KeepAlive`), `munlock` ทำให้ `VmLck` ลดลง, บอร์ดกลับเป็น **LED แดง (`SEALED`)**
     - *(สรุปเสริมเรื่องดึงปลั๊ก: "ถ้าขโมยบอร์ดโดยดึงปลั๊กไฟออก กุญแจที่อยู่ใน Volatile RAM จะหายไปทั้งหมด บูตใหม่ก็กลับมา `SEALED` เสมอ")*
  3. *(6:50–7:30)* **ตรวจความถูกต้องของ Audit Log (Terminal 4):**
     - ใน **Terminal 4** กด `Ctrl+C` แล้วรัน:
       ```bash
       sudo ./audit-verifier --file logs/audit.ndjson
       ```
       -> โชว์ **`[OK] Verified ... records. Hash chain is intact.`**
     - เปิด `logs/audit.ndjson` แก้ตัวอักษร 1 ตัว (เช่น `sudo nano logs/audit.ndjson`) แล้วรัน `sudo ./audit-verifier --file logs/audit.ndjson` ซ้ำ -> โชว์ **`[FAIL] Tampering or corruption detected`** ชี้บรรทัดที่ถูกแก้ไขได้ทันที

---

## 4. คู่มือตอบคำถามอาจารย์ (Q&A ช่วง 7:30 – 10:00)

| คำถามที่อาจารย์มักถาม | แนวทางตอบสั้น กระชับ ตรงประเด็น |
| :--- | :--- |
| **1. ทำไมต้องปิด Swap และใช้ `unix.Mlock`?** | ปกติ Linux Kernel อาจย้ายหน้า RAM ที่ไม่ได้ใช้ลง Swap บน MicroSD Card ถ้ากุญแจถูก swap ลงดิสก์แล้วมีคนถอด SD Card ไปอ่านก็จะกู้กุญแจได้ การปิด Swap (`swapoff -a`) ร่วมกับ `unix.Mlock` จึงบังคับให้กุญแจอยู่ใน Volatile RAM เท่านั้น |
| **2. ทำไมไม่ส่งข้อมูลผู้ป่วยมาเข้ารหัสบน Pi ตรงๆ (ทำไมใช้ Envelope Encryption)?** | Raspberry Pi 3 มี CPU และ RAM จำกัด หากส่งไฟล์หรือข้อมูลขนาดใหญ่มาเข้ารหัสบน Pi จะเกิดคอขวด เราจึงใช้ Pi สร้างและห่อเฉพาะ **DEK (256-bit)** แล้วให้ App Server นำไปเข้ารหัสข้อมูลเองด้วย AES-256-GCM และลบ `plaintext_dek` ทิ้งทันที |
| **3. ถ้า App Server โดนแฮก (RCE / SQLi) ระบบยังป้องกันอะไรได้?** | แฮกเกอร์ที่ยึด App Server จะมีแค่ `client.crt` (ยิงขอ DEK ใหม่ได้) แต่ไม่สามารถ **ถอดรหัสข้อมูลเก่า (`decrypt`)** หรือ **เซ็นเอกสาร (`sign`)** ได้เลย เพราะต้องผ่านการกดปุ่มจริงบน Pi และมี Rate Limit + Nonce กัน Replay |
| **4. Key 2-of-3 (Shamir) ต่างจากปุ่มกด 2 ปุ่มยังไง?** | **Shamir 2-of-3** คือรหัส Share 3 ชุด ใช้ครั้งเดียวตอน **Unseal** เพื่อประกอบ Master Key เข้า RAM (ป้องกันคนเดียวถือรหัสทั้งหมด) ส่วน **ปุ่มกด GPIO 2 ปุ่ม** คือ Physical Presence ใช้ยืนยันคำสั่ง Critical ทีละครั้งขณะเครื่องทำงาน |
| **5. ถ้าใช้ Go แล้ว Compiler ลบโค้ดล้าง RAM (`Zeroize`) ทิ้งล่ะ?** | ใน `internal/crypto/engine.go` เราวนเขียน `0x00` ทับ slice แล้วเรียก `runtime.KeepAlive(b)` ต่อท้าย เพื่อบังคับไม่ให้ Go compiler ทำ dead-store elimination ลบ loop ล้างหน่วยความจำทิ้งก่อน `munlock` |
