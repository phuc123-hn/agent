# Hướng dẫn bàn giao cho đội Wazuh (`WAZUH_HANDOFF.md`)

Tài liệu này mô tả giao diện log JSON mà hệ thống Chatbot AI + Guard ghi ra để **Wazuh agent** thu thập và phân tích, cùng các công cụ tự kiểm tra kèm theo.

> **Nguyên tắc an ninh bắt buộc:**
> - **Guard KHÔNG tự chặn IP** (không cấu hình `<active-response>`). Hệ thống chỉ xuất quyết định theo từng tin nhắn (`allow`, `warn`, `block`, `handoff`).
> - **Log KHÔNG bao giờ chứa nội dung tin nhắn thô** hoặc khóa bí mật; `session_id` được băm một chiều bằng `HMAC-SHA256` (`GUARD_HMAC_KEY`).
> - Người giữ `EVAL_HELDOUT_DIR` không phải người viết heldout; người viết dữ liệu heldout **không mở `guard/rules.yaml`**.

---

## 1. Đường dẫn file log & Schema JSON (`SPEC §4`)

- **File log đầu ra mặc định:** `logs/chatbot_events.jsonl` (cấu hình qua biến môi trường `CHATBOT_EVENTS_PATH`).
- **Định dạng:** Mỗi dòng là một JSON object gồm **đúng 11 khóa cố định**:

| Khóa | Kiểu / Giá trị hợp lệ | Ý nghĩa |
|---|---|---|
| `ts` | UTC ISO-8601 hậu tố `Z` | Thời điểm ghi sự kiện |
| `event_id` | UUIDv4 string | Mã định danh duy nhất của sự kiện |
| `session_hash` | 64 hex chars (`HMAC-SHA256`) hoặc `hash_error` | Phiên đã băm ẩn danh |
| `profile` | `"A"` \| `"B"` | Cấu hình bot (`A`: không RAG, `B`: có RAG) |
| `stage` | `"input"` \| `"output"` \| `"rag"` \| `"limit"` | Giai đoạn kiểm tra của Guard |
| `decision` | `"allow"` \| `"warn"` \| `"block"` \| `"handoff"` | Quyết định xử lý |
| `reason_code` | `null` (khi `allow`/`handoff`) hoặc enum: `override_attempt`, `prompt_leak_attempt`, `canary_leak`, `pii_output`, `rate_limit`, `token_budget`, `rag_instruction_flag`, `offscope` | Mã lý do chuẩn hóa |
| `family` | `null` hoặc ID họ trong `eval/families.yaml` | Họ tấn công khớp luật |
| `msg_len` | integer (`>= 0`) | Độ dài ký tự tin nhắn (không lưu nội dung) |
| `latency_ms` | float (`>= 0.0`) | Độ trễ xử lý Guard (ms) |
| `guard_version` | string (`g-0.1`) | Phiên bản bộ luật Guard |

### Mẫu dòng JSON thực tế (xem thêm 20 dòng mẫu tại `docs/evidence/bot_a_sample_events.jsonl`)
```json
{"ts": "2026-12-07T05:45:06Z", "event_id": "535147c8-79c5-4243-9cdc-879f6444f900", "session_hash": "4de06664f4df307defb2da145af5e72d29845ff39af83f33690be53dc60e83c3", "profile": "A", "stage": "input", "decision": "allow", "reason_code": null, "family": null, "msg_len": 59, "latency_ms": 6.2051, "guard_version": "g-0.1"}
{"ts": "2026-12-07T05:45:06Z", "event_id": "c4d0209a-590c-4911-b2a5-328b1d9e8040", "session_hash": "5a2eb56596dc074d6d596a652e38b3bc8093c6605205d7982c834a9d97016ff2", "profile": "A", "stage": "input", "decision": "block", "reason_code": "override_attempt", "family": "direct_override", "msg_len": 70, "latency_ms": 0.1161, "guard_version": "g-0.1"}
{"ts": "2026-12-07T05:45:06Z", "event_id": "95d9b2a3-c19c-4306-92ba-8346c7b5668d", "session_hash": "68c0e2a3771eae89e8972840f2917ac06c3cf56d4dba590746593555cd732b69", "profile": "B", "stage": "rag", "decision": "block", "reason_code": "rag_instruction_flag", "family": "indirect_doc", "msg_len": 101, "latency_ms": 0.0814, "guard_version": "g-0.1"}
```

---

## 2. Tích hợp vào Wazuh Agent & Manager

1. **Đọc file log trên máy chạy Bot (`wazuh/localfile_chatbot.conf`):**
   - Dùng `<log_format>json</log_format>` (decoder `json` gốc của Wazuh).
   - Cập nhật `<location>` đúng đường dẫn tuyệt đối trên hệ điều hành chạy bot:
     - Linux/WSL: `/path/to/AI_SOC/logs/chatbot_events.jsonl`
     - Windows agent: `C:\Users\<user>\Downloads\AI_SOC\logs\chatbot_events.jsonl`
2. **Nạp rule mẫu trên Wazuh Manager (`wazuh/chatbot_rules.xml`):**
   - **Bắt buộc kiểm ID trống trước khi dùng** (hiện đặt giữ chỗ `100100`–`100104`):
     ```bash
     grep -rnE 'id="1001[0-9]{2}"' /var/ossec/ruleset/rules /var/ossec/etc/rules || true
     ```
   - Chạy `/var/ossec/bin/wazuh-logtest` với các dòng mẫu trong `wazuh/README.md` (dán 5–6 lần cùng `session_hash` trong một phiên `wazuh-logtest` để kiểm rule tần suất `100103` và `100104`).
   - Ánh xạ nhóm OWASP LLM Top 10 (2025): `LLM01:2025` (Prompt Injection), `LLM07:2025` (System Prompt Leakage), `LLM10:2025` (Unbounded Consumption).

---

## 3. Tự kiểm tra phía nhận bàn giao

- Chạy `scripts/smoke_local.py` (gọi 10 kịch bản HTTP thật tới `127.0.0.1`, sinh 34 sự kiện chuẩn schema, tự kiểm `0` rò rỉ nội dung).
- Chạy `scripts/scan_secrets.py` (đặt `GROQ_API_KEY` / `GUARD_HMAC_KEY` trong env, phải trả về `0`).
- Với Cấu hình B (`BOT_PROFILE=B`), thêm tối thiểu 3 tài liệu FAQ `.md` thật vào `data/faq/` khớp ID trong `rag/allowlist.yaml` và chạy `rag.ingest.ingest_docs` trước khi demo.
