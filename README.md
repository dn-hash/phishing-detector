# Planning-Phishing-Detection
ระบบตรวจจับและประเมินความเสี่ยงของเว็บไซต์หลอกลวง (Phishing) จากโครงสร้าง URL แบบเรียลไทม์ พัฒนาขึ้นในรูปแบบ **Web Application**, **Chrome Extension** และ **Python Flask Backend** ร่วมกับโมเดล Machine Learning

## ✨ คุณสมบัติหลัก (Features)

* **รองรับการใช้งาน 2 ช่องทาง:**
  * **Web Application:** หน้าเว็บสำหรับวางลิงก์ URL เพื่อตรวจสอบคะแนนความเสี่ยง (0–100) พร้อมแสดงเหตุผลประกอบการวิเคราะห์
  * **Chrome Extension (Manifest V3):** ส่วนขยายบนเบราว์เซอร์ที่สามารถดึง URL ของแท็บปัจจุบันมาประเมินความเสี่ยงได้ทันที
* **ระบบวิเคราะห์แบบ Hybrid (AI + Rule-based):**
  * วิเคราะห์โครงสร้างลิงก์จาก 11 คุณลักษณะ เช่น การใช้ HTTPS, IP Address, นามสกุลโดเมน (TLD), จำนวน Subdomain, ความยาว URL, คำน่าสงสัย และการปลอมแปลงชื่อแบรนด์ (Typosquatting)
  * ประมวลผลร่วมกับโมเดล Random Forest (`model.joblib`) เพื่อคำนวณความน่าจะเป็นและระดับความเสี่ยง
* **Offline Fallback Mode:** หากไม่สามารถเชื่อมต่อกับเซิร์ฟเวอร์ Backend ได้ ระบบหน้าเว็บและ Extension จะสลับไปใช้กฎวิเคราะห์ในฝั่ง JavaScript แทนโดยอัตโนมัติ ทำให้ใช้งานได้อย่างต่อเนื่อง

## 📂 โครงสร้างโปรเจกต์ (Project Structure)

```text
phishing-detector/
├── backend/
│   ├── app.py             # Flask REST API (/api/health, /api/analyze)
│   ├── features.py        # โมดูลสกัดคุณลักษณะเด่นจาก URL (Feature Extraction)
│   ├── train_model.py     # สคริปต์สร้างชุดข้อมูลจำลองและเทรนโมเดล Random Forest
│   ├── model.joblib       # ไฟล์โมเดลที่เทรนแล้วพร้อมใช้งาน
│   └── test_backend.py    # สคริปต์ทดสอบการทำงานของ API
├── extension/
│   ├── manifest.json      # ไฟล์ตั้งค่า Chrome Extension (Manifest V3)
│   ├── popup.html         # หน้าต่าง UI ของ Extension
│   └── popup.js           # สคริปต์ดึง URL ปัจจุบันและเชื่อมต่อ API
├── index.html             # หน้าหลักของ Web Application
├── styles.css             # สไตล์การตกแต่งหน้าเว็บ
└── script.js              # สคริปต์ควบคุมหน้าเว็บและระบบวิเคราะห์สำรอง (Local Mode)
🚀 วิธีติดตั้งและรันใช้งาน (Getting Started)
1. รันฝั่ง Backend (Python Flask + ML)
ต้องติดตั้ง Python 3 และไลบรารีที่จำเป็นก่อน (flask, flask-cors, scikit-learn, joblib):

Bash
pip install flask flask-cors scikit-learn joblib
cd backend
python app.py
เซิร์ฟเวอร์จะทำงานที่ http://localhost:5000 (หากยังไม่มีไฟล์โมเดล ระบบจะรัน train_model.py เพื่อสร้างโมเดลให้อัตโนมัติ)

2. ใช้งานผ่าน Web Application
เปิดไฟล์ index.html บนเว็บเบราว์เซอร์ (หรือรันผ่าน Live Server)

วาง URL ที่ต้องการตรวจสอบแล้วกดปุ่ม สแกน

3. ติดตั้ง Chrome Extension
เปิด Google Chrome แล้วไปที่ chrome://extensions/

เปิดโหมด Developer mode (มุมขวาบน)

กด Load unpacked แล้วเลือกโฟลเดอร์ extension/ ของโปรเจกต์นี้

🧪 การทดสอบระบบ (Testing)
เมื่อเปิดเซิร์ฟเวอร์ app.py แล้ว สามารถรันสคริปต์ทดสอบ Endpoint ได้ด้วยคำสั่ง:

Bash
python backend/test_backend.py
⚠️ ข้อจำกัดของเวอร์ชันปัจจุบันและแผนพัฒนาต่อ (Limitations & Future Work)
โปรเจกต์นี้พัฒนาขึ้นเป็น Proof-of-Concept (Prototype) เพื่อทดลองเชื่อมต่อระบบ Web, Browser Extension และ ML Pipeline เข้าด้วยกัน โดยมีข้อจำกัดและแนวทางต่อยอดดังนี้:

ชุดข้อมูลเทรน: โมเดลปัจจุบันเทรนจากชุดข้อมูลจำลอง (Synthetic Dataset) ในไฟล์ train_model.py ในอนาคตวางแผนนำข้อมูลฟิชชิ่งจริงจากฐานข้อมูลอย่าง PhishTank หรือ OpenPhish มาใช้เทรนเพื่อเพิ่มความแม่นยำและลด Overfitting

ขอบเขตการวิเคราะห์: ปัจจุบันตรวจสอบเฉพาะข้อความของ URL เท่านั้น สามารถต่อยอดด้วยการเช็กอายุโดเมน (WHOIS) และวิเคราะห์โครงสร้าง HTML/DOM ของหน้าเว็บจริงเพิ่มเติมได้
