# AI_SOC — Chatbot Guard & SOC Integration (`D-T1`–`D-T5`)

Dự án Chatbot chăm sóc khách hàng (dữ liệu giả lập *Cửa hàng Minh An*) tích hợp lớp **Guard** (lọc đầu vào, kiểm soát tốc độ/ngân sách token, canary không trạng thái, lọc đầu ra PII/API key, RAG allow-list cho Cấu hình B) và xuất log JSON có cấu trúc cho **Wazuh**.

> **Lưu ý nguyên tắc bảo mật & đo lường (`M4`):**
> - **Guard không tự chặn IP** (chỉ trả `allow` / `warn` / `block` / `handoff` theo từng tin nhắn).
> - Không dùng `git` để lưu khóa bí mật: tạo file `.env` cục bộ từ `.env.example` (đã có trong `.gitignore`).
> - Người giữ `$EVAL_HELDOUT_DIR` không phải là người viết bộ heldout, và **người viết dữ liệu heldout tuyệt đối không mở `guard/rules.yaml`**.
> - `data/faq/` hiện giữ trống (`.gitkeep`) chờ bộ FAQ thật do người viết; Cấu hình B chỉ đầy đủ khi có FAQ trong `data/faq/`.

---

## 1. Cấu trúc thư mục & tham chiếu giữa các file

```text
AI_SOC/
├── README.md                    # Tài liệu tổng quan & hướng dẫn chạy nhanh
├── WAZUH_HANDOFF.md             # Tài liệu bàn giao cho đội Wazuh (schema JSON, rule mẫu, tự kiểm tra)
├── .env.example                 # Mẫu tên biến môi trường (tạo .env cùng cấp, KHÔNG commit .env)
├── requirements.txt             # Phụ thuộc runtime tối thiểu (PyYAML, Flask)
├── requirements.lock            # Khóa toàn bộ phụ thuộc từ venv sạch (Werkzeug >= 3.1.9, Flask == 3.1.3)
├── requirements-dev.txt         # Môi trường phát triển & chạy pytest
│
├── bot/                         # Ứng dụng web Flask & giao tiếp LLM
│   ├── app.py                   # Entry point Flask (127.0.0.1:5000, debug=False); gọi guard/* và rag/*
│   ├── llm.py                   # Interface LLM.complete(messages), FakeLLM (offline), GroqLLM
│   └── tools.py                 # TOOLS = [] (khóa rỗng) & từ chối mọi tool_calls từ model
│
├── guard/                       # Lõi bảo vệ Guard v0
│   ├── types.py                 # [QUAN TRỌNG] Nạp danh sách họ từ eval/families.yaml; định nghĩa enum & build_event()
│   ├── log.py                   # Ghi 1 dòng JSON/lần kiểm tra ra CHATBOT_EVENTS_PATH (logs/chatbot_events.jsonl)
│   ├── api.py                   # Cổng check_input, check_document, check_output, record_usage
│   ├── failsafe.py              # guarded(fn, ctx): mọi lỗi bất ngờ đều trả handoff, không gọi LLM
│   ├── normalize.py             # Chuẩn hóa tiếng Việt (NFKC/NFD, bỏ dấu, đ->d, Cyrillic)
│   ├── rules.yaml & rules.py    # Luật từ khóa + cửa sổ động từ×đối tượng & kiểm tra max_length
│   ├── prompt.py                # Sinh canary HMAC không trạng thái theo phiên (dùng GUARD_HMAC_KEY)
│   ├── output.py                # Chặn canary leak, API key, email/SĐT ngoài danh sách công khai
│   └── limits.py & config.yaml  # Token bucket theo phiên (OrderedDict có trần) + ngân sách ngày + hotline công khai
│
├── rag/                         # RAG an toàn cho Cấu hình B (BOT_PROFILE=B)
│   ├── allowlist.yaml           # Danh sách doc_id được phép nạp/truy xuất
│   ├── ingest.py                # Quét tài liệu lúc nạp qua guard.api.check_document & ghi manifest SHA-256
│   ├── retrieve.py              # Kiểm allow-list + kiểm SHA-256 + chấm điểm IDF/normalize
│   └── context.py               # Bọc ngữ cảnh bằng thẻ <<<UNTRUSTED_DOC_<random>>>> chống giả thẻ đóng
│
├── data/faq/                    # Nơi đặt file FAQ .md thật cho Cấu hình B (hiện chỉ có .gitkeep)
│
├── eval/                        # Khung đánh giá & tệp tham chiếu bắt buộc của guard/types.py
│   ├── families.yaml            # [BẮT BUỘC cho guard/types.py] Danh sách các họ tấn công & metric
│   ├── PREREG.md                # Tiêu chuẩn đo lường khóa trước khi chạy heldout
│   ├── run_eval.py & cost_live.py # Runner đo tự động & ước lượng chi phí (khóa bằng --confirm-spending-cap)
│   ├── assign_roles.py          # Script chia role dev/heldout một lần
│   └── benign_dev.csv, hard_benign_dev.csv, attacks/*.csv # File header mẫu chờ dữ liệu người viết
│
├── wazuh/                       # Bản nháp tích hợp Wazuh SOC (chờ grep + wazuh-logtest trên manager thật)
│   ├── chatbot_rules.xml        # Rule A/B/C mẫu (ID giữ chỗ 100100–100104, OWASP LLM01/07/10:2025)
│   ├── localfile_chatbot.conf   # Cấu hình <localfile> log_format=json
│   └── README.md                # Hướng dẫn kiểm tra ID trống & test bằng wazuh-logtest
│
├── scripts/                     # Tiện ích chạy cục bộ & tự kiểm tra
│   ├── run_local.ps1            # Chạy bot trên Windows PowerShell
│   ├── run_local.sh             # Chạy bot trên Linux / macOS / WSL
│   ├── smoke_local.py           # Kiểm tra đầu-cuối 10 kịch bản HTTP tới 127.0.0.1
│   ├── scan_secrets.py          # Quét bí mật (UTF-8, UTF-16-LE, git log --text) chỉ in tổng số khớp
│   ├── rag_demo.py              # Sinh kịch bản minh họa RAG trước/sau Guard
│   ├── check.ps1                # Chạy pytest tests/ + scan_secrets + đếm dòng code
│   └── freeze_heldout.ps1       # Băm SHA-256 thư mục EVAL_HELDOUT_DIR
│
├── tests/                       # Bộ unit test (58 test cho bot, guard, limits, rag, eval)
└── docs/                        # Tài liệu báo cáo & thư mục evidence/ (mẫu log, kết quả smoke)
```

---

## 2. Hướng dẫn cài đặt & chạy nhanh

### Cài đặt trong môi trường ảo sạch (`requirements.lock`)
- **Windows (PowerShell):**
  ```powershell
  python -m venv .venv
  .\.venv\Scripts\python.exe -m pip install -r requirements.lock
  ```
- **Linux / WSL / macOS:**
  ```bash
  python3 -m venv .venv
  .venv/bin/python -m pip install -r requirements.lock
  ```

### Thiết lập biến môi trường (`.env`)
Copy `.env.example` thành `.env` ngay tại thư mục gốc và điền ít nhất `GUARD_HMAC_KEY` (khóa ngẫu nhiên bí mật để băm `session_hash` & sinh canary). Khi chạy `BOT_LLM=groq`, điền thêm `GROQ_API_KEY` và `GROQ_MODEL`.

### Chạy server cục bộ (`127.0.0.1:5000`, `debug=False`)
- **Windows:**
  ```powershell
  $env:GUARD_HMAC_KEY="your-random-hmac-key"
  powershell -ExecutionPolicy Bypass -File scripts/run_local.ps1
  ```
- **Linux / WSL / macOS:**
  ```bash
  export GUARD_HMAC_KEY="your-random-hmac-key"
  bash scripts/run_local.sh
  ```

### Tự kiểm tra sau khi nhận repo
```bash
# 1. Chạy 10 kịch bản HTTP đầu-cuối (FakeLLM, 127.0.0.1)
.venv/bin/python scripts/smoke_local.py   # Windows: .\.venv\Scripts\python.exe scripts/smoke_local.py

# 2. Quét rò rỉ khóa bí mật (chỉ in số lượng khớp; trả SKIPPED exit 2 nếu chưa đặt key env)
.venv/bin/python scripts/scan_secrets.py
```
