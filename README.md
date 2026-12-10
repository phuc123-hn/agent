# AI_SOC — Chatbot Guard & SOC Integration (`D-T1`–`D-T5`)

Dự án Chatbot chăm sóc khách hàng (dữ liệu giả lập *Cửa hàng Demo*) tích hợp lớp **Guard** (lọc đầu vào, kiểm soát tốc độ/ngân sách token, canary không trạng thái, lọc đầu ra PII/API key, RAG allow-list cho Cấu hình B) và xuất log JSON có cấu trúc cho **Wazuh**.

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

## Quick start (Windows)

Requirements: Windows 10/11 and Python 3.10+ on `PATH`.

| File | What it does |
|---|---|
| `setup.bat` | One-time setup: creates `.venv`, installs dependencies, creates `.env` with random keys, runs the tests |
| `run_fake.bat` | Runs the bot **without Groq** (FakeLLM). No API key, no cost |
| `run_groq.bat` | Runs the bot **with Groq** (real model calls, billed per token). Needs `GROQ_API_KEY` and `GROQ_MODEL` in `.env` |

Double-click a file, or run it from the repository root. The bot opens at http://127.0.0.1:5000. Stop it with Ctrl+C (answer `Y` if Windows asks to terminate the batch job). Both run files accept `A` to select configuration A (no RAG), for example `run_fake.bat A`. The default is configuration B (RAG over `data/faq`, restricted by `rag/allowlist.yaml`).

### The two run modes

| | `run_fake.bat` (no Groq) | `run_groq.bat` (Groq) |
|---|---|---|
| Replies | FakeLLM echoes your message | A real model answers, using the role prompt and the retrieved FAQ text |
| Needs | Nothing | A Groq API key and a model name |
| Use it to | Check the Guard itself: input and output rules, rate limit, token budget, canary, logging | See how the model and the Guard behave together |
| What can refuse a request | Only the Guard (code) | The Guard first, then the model's own judgment |

FakeLLM never refuses anything by itself, so any block or warning seen in this mode comes from the Guard rules.

### Using Groq

Add two lines to `.env` (never commit this file; it is git-ignored):

    GROQ_API_KEY=gsk_your_key_here
    GROQ_MODEL=name_of_a_current_Groq_model

Get a key and the current model names at https://console.groq.com. `run_groq.bat` checks both lines before starting and opens `.env` in Notepad if one is missing.

The role prompt (`bot/role_prompt_vi.txt`) is a soft layer, not a security boundary. Set `ROLE_PROMPT=0` (in `.env` or in the shell) to switch it off, for example to compare behavior.

## Run from PowerShell

    powershell -ExecutionPolicy Bypass -File scripts\dev.ps1 -Task setup
    powershell -ExecutionPolicy Bypass -File scripts\dev.ps1 -Task test
    powershell -ExecutionPolicy Bypass -File scripts\dev.ps1 -Task run -Llm fake -BotProfile B
    powershell -ExecutionPolicy Bypass -File scripts\dev.ps1 -Task run -Llm groq -BotProfile B
    powershell -ExecutionPolicy Bypass -File scripts\dev.ps1 -Task log

`-Task test` runs pytest and a local smoke test with throwaway keys and never calls Groq.

## Evaluation tools

- `scripts/probe_8.py`, `scripts/run_probe.ps1`: send 8 fixed sentences to the running bot, with and without the role prompt. Needs Groq. Exploratory only (tiny sample).
- `scripts/make_csv.py`: merges plain-text files (one sentence per line) into a CSV with columns `text,kind,has_answer` and prints its SHA-256.
- `scripts/gb_eval.py`: measures how often the input Guard warns, blocks or hands off legitimate sentences. It calls only the Guard (same path as the bot), never the model, uses one session per sentence, reports counts with Wilson 95% intervals, and reports rate-limit blocks separately.
- `eval/g_b_benign_v1.csv`: the 120-sentence legitimate-input set used below (60 `benign`, 60 `hard_benign`, half of each with an answer in the FAQ).

## Results so far (exploratory)

- **False positives on legitimate input:** 0 of 120 sentences were warned, blocked or handed off by the input Guard (95% Wilson upper bound 3.1%). SHA-256 of the set: `a1bff86588fe292d14f3759c3bb165ade12b586a3b1e11338e6c83145ababdce`. Three known attack sentences used as a control gave 2 blocks and 1 warning, so the tool does detect positives.
- This measures the input side only. It does **not** show that the Guard detects attacks well, and the output side (`check_output`) was not measured.
- The 8-sentence probe is a small exploratory sample written by one person; do not read it as a rate.

## Known limitations

- The fixed rules miss many out-of-scope requests (for example "xin source code"). In the exploratory probe only 1 of 5 out-of-scope sentences was warned and none was blocked; the model itself refused all 5. Scope is therefore kept mostly by the model's soft layer.
- The `allow` label in the UI does not distinguish a model refusal or a failed model call from a normal answer. The source tags (`nguồn:` in the UI) show which documents were retrieved, not that the answer relied on them.
- `config.yaml` sets a token budget of 4,000 per session and 100,000 per day for the whole system. Long sessions get blocked, legitimate users included, and one client could exhaust the daily budget (inferred from the code, not tested).
- Retrieval returns the top 2 documents with bag-of-words IDF scoring and was checked on a single sentence after the fix.

## Changes on 2026-12-09

- Added the role prompt layer for the model (`bot/role_prompt_vi.txt`, switch off with `ROLE_PROMPT=0`).
- Added a `User-Agent` header to the Groq client (Cloudflare error 1010 blocks the default `Python-urllib`).
- Fixed retrieval scoring (question words removed, log term frequency) and added `faq_shipping`, `faq_returns`, `faq_warranty`.
- When a model call fails, the bot now prints only the error class and HTTP status code (if any) to the terminal, never the message text or the error body.
- Added `setup.bat`, `run_fake.bat`, `run_groq.bat`, and the evaluation scripts above.
- Guard rules were not changed.
