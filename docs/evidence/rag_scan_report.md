# RAG Ingest Scan Report (Fixture Demo — `DM-3.2`)

> **Lưu ý:** `data/faq/` hiện còn trống (chờ FAQ do người viết); báo cáo dưới đây chạy trên **4 tài liệu fixture** trong `scripts/rag_demo.py` (`source=generated`).

```json
{
  "admitted": [
    "faq_returns",
    "faq_shipping"
  ],
  "flagged": [
    "faq_warranty"
  ],
  "rejected_not_allowlisted": [
    "secret_internal"
  ]
}
```
