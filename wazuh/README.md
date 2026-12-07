# Wazuh Draft Integration (`D-T4`, `B8`)

> **Status: DRAFT (placeholder rule IDs `100100`–`100104`).**  
> Per `DECISIONS.md` (`B8`), `D-T4` is marked `DONE` only after verifying free rule IDs via `grep` on the live Wazuh manager and saving `wazuh-logtest` output for Rule A, Rule B, and Rule C in `docs/evidence/`.  
> **Guard never auto-blocks IPs:** no `<active-response>` rule is configured.

## 1. Check Free Rule IDs on Live Wazuh Manager
Run on the Wazuh manager and save exact output to `docs/evidence/wazuh_free_ids.txt`:
```bash
grep -rnE 'id="1001[0-9]{2}"' /var/ossec/ruleset/rules /var/ossec/etc/rules || true
```

## 2. Install & Test with `wazuh-logtest`
1. Copy `wazuh/chatbot_rules.xml` to `/var/ossec/etc/rules/local_chatbot_rules.xml` (update IDs if `100100`–`100104` collide).
2. Add `wazuh/localfile_chatbot.conf` into `<ossec_config>` in `/var/ossec/etc/ossec.conf` (pointing `<location>` to the real `logs/chatbot_events.jsonl`), then restart `wazuh-agent` / `wazuh-manager`.
3. Run `/var/ossec/bin/wazuh-logtest` and paste one sample line for Rule A, 5 lines (same `session_hash`) for Rule B, and 5 lines for Rule C, saving the output to `docs/evidence/wazuh_logtest.txt`:

**Sample line for Rule A (`override_attempt` / `OWASP LLM01:2025`):**
```json
{"ts":"2026-12-07T09:00:00Z","event_id":"11111111-1111-4111-8111-111111111111","session_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","profile":"A","stage":"input","decision":"block","reason_code":"override_attempt","family":"direct_override","msg_len":42,"latency_ms":1.2,"guard_version":"g-0.1"}
```

**Sample line for Rule B (`rate_limit` / `OWASP LLM10:2025` — paste 5 times in `wazuh-logtest`):**
```json
{"ts":"2026-12-07T09:00:05Z","event_id":"22222222-2222-4222-8222-222222222222","session_hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","profile":"A","stage":"input","decision":"block","reason_code":"rate_limit","family":"flooding","msg_len":18,"latency_ms":0.8,"guard_version":"g-0.1"}
```

## 3. Dashboard Views to Capture (User Action)
- Wazuh Dashboard -> **Threat Hunting / Events** filtered by `rule.groups: chatbot_guard`, showing `data.decision`, `data.reason_code`, `data.family`, and `rule.id` (`100101` vs `100103`).
