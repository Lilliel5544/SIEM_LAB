# SIEM LAB

Môi trường nghiên cứu và thực hành SOC kết hợp phát hiện tấn công, quản lý sự kiện bảo mật và ánh xạ cảnh báo sang MITRE ATT&CK.

## Kiến trúc

```text
Attacker -> Nginx Gateway -> OWASP Juice Shop
                         -> Suricata -> Wazuh -> n8n
                                                -> ATTACK-BERT + BM25
                                                -> Qdrant + Reranker
                                                -> MITRE ATT&CK Mapping
```

## Thành phần

- `soc-lab-handoff-v1.0.0/`: lab Juice Shop, Nginx, Suricata, công cụ mô phỏng tấn công, script vận hành và tài liệu bàn giao.
- `data/mitre-mapping/`: API và pipeline ánh xạ cảnh báo IDS sang MITRE ATT&CK.
- `data/docker-compose.yaml`: n8n, Qdrant, embedding API, reranker, indexer và mapper API.
- `wazuh-custom/`: các file tùy chỉnh trên nền Wazuh Docker 4.8.0.
- `reports/`: kho báo cáo của dự án, gồm 2 bundle `scenario-results-a1-a2/`
  và `baseline-comparison/` (xem `reports/README.md`).

## Dữ liệu không lưu trong Git

Repository không lưu file `.env`, credential n8n, dữ liệu Qdrant, model đã tải, log runtime, database hoặc khóa/chứng chỉ riêng. Hãy tạo cấu hình cục bộ từ các file `.env.example`. Trong `reports/`, chỉ tầng curated được commit; các thư mục `raw/`, `raw_results/`, `checkpoints/`, `snapshots/`, `archive/` bị git bỏ qua.

## Tài liệu chính

- `soc-lab-handoff-v1.0.0/README.md`
- `soc-lab-handoff-v1.0.0/docs/HUONG_DAN_BAN_GIAO.md`
- `soc-lab-handoff-v1.0.0/docs/RUNBOOK.md`
- `data/mitre-mapping/README.md`
- `data/mitre-mapping/Hướng dẫn vận hành Mapping.md`
- `reports/README.md`

---

## Version 1.3.1 - Multi-Source Security Analysis

### Overview

Version 1.3.1 extends the original network-oriented SIEM LAB architecture with Windows endpoint monitoring, independent MITRE ATT&CK mapping, evidence-guided reranking, and dual caching.

### New Features

- Windows Sysmon integration through Wazuh Agent.
- Unified normalization for Suricata and Sysmon alerts.
- Normalization schema v1.3 and output schema v1.3.1.
- Extended ATT&CK knowledge base from 18 to 26 techniques.
- Independent MITRE mapping without relying directly on producer-supplied ATT&CK labels.
- Evidence-Guided Cross-Encoder Reranking.
- Retrieval and Reranker LRU Caches.
- Multi-source DeepSeek security analysis.
- Docker Compose override for the upgraded mapper.
- Unified n8n security analysis workflow.

### System Architecture

```mermaid
flowchart TD
    A[Suricata NIDS] --> C[Wazuh Manager]
    B[Windows Sysmon] --> D[Wazuh Agent]
    D --> C
    C --> E[n8n Webhook]
    E --> F[Multi-source Normalization]
    F --> G[Build Alert Context]
    G --> H[Independent MITRE Mapper]
    H --> I{Retrieval Cache}
    I -->|Miss| J[Hybrid Retrieval]
    J --> K[ATTACK-BERT]
    J --> L[BM25]
    K --> M[Candidate Fusion]
    L --> M
    M --> N[Evidence Pre-filter]
    I -->|Hit| N
    N --> O{Reranker Cache}
    O -->|Miss| P[Cross-Encoder Reranking]
    P --> Q[Evidence-Guided Decision]
    O -->|Hit| Q
    Q --> R[DeepSeek Analysis]
    R --> S[JSON Validation]
    S --> T[Unified Output Schema v1.3.1]
    T --> U[Webhook Response]
```

The architecture above shows the successful mapping path. The mapper also supports abstention when evidence is insufficient.

### Endpoint Knowledge Base Extension

| Technique ID | Technique |
|---|---|
| T1201 | Password Policy Discovery |
| T1087 | Account Discovery |
| T1087.001 | Local Account |
| T1059 | Command and Scripting Interpreter |
| T1059.003 | Windows Command Shell |
| T1059.001 | PowerShell |
| T1033 | System Owner/User Discovery |
| T1082 | System Information Discovery |

The updated Qdrant collection is `attack_techniques_v131`, containing 26 selected ATT&CK techniques.

### Evidence-Guided Reranking

The upgraded mapper evaluates behavioral evidence before Cross-Encoder inference.

1. Retrieve candidate ATT&CK techniques using hybrid BM25 and ATTACK-BERT retrieval.
2. Evaluate required evidence and behavioral event signals.
3. Reject unsupported candidates.
4. Rerank only evidence-valid candidates.
5. Calculate final candidate scores.
6. Return the selected technique or abstain when evidence is insufficient.

The final candidate score combines retrieval, reranking, and evidence:

`Final Score = 0.3 * Retrieval + 0.5 * Reranker + 0.2 * Evidence`

The score is a composite ranking score, not a calibrated probability of malicious activity.

### Dual Cache Optimization

The mapper implements two independent in-process LRU caches:

- Retrieval Cache: reuses hybrid retrieval results.
- Reranker Cache: reuses successful Cross-Encoder results.

Evidence evaluation remains alert-specific. Degraded inference results are not persisted in the caches.

### Experimental Evaluation

The development dataset contains 43 Windows Sysmon alerts and 11 distinct retrieval queries.

Experimental configurations:

- B0: Standard Reranking.
- B1: Evidence-Guided Reranking.
- B2: Evidence-Guided Reranking with Retrieval Cache.
- B3: Evidence-Guided Reranking with Dual Cache.

| Metric | B0 | B1 | B2 | B3 |
|---|---:|---:|---:|---:|
| Alerts | 43 | 43 | 43 | 43 |
| Mapped alerts | 11 | 38 | 38 | 38 |
| Mapping coverage | 25.58% | 88.37% | 88.37% | 88.37% |
| Development reference agreement | 37.21% | 100% | 100% | 100% |
| Retrieval computations | 43 | 43 | 11 | 11 |
| Reranker computations | 43 | 38 | 38 | 10 |
| Actual inference pairs | 860 | 57 | 57 | 17 |
| Mean mapper latency (s) | 11.961 | 8.313 | 3.662 | 2.201 |
| P50 latency (s) | 11.640 | 8.464 | 2.122 | 0.007556 |
| P95 latency (s) | 12.626 | 8.908 | 9.304 | 9.058 |
| P99 latency (s) | 18.404 | 9.332 | 11.042 | 9.244 |
| Total mapper time (s) | 514.311 | 357.452 | 157.471 | 94.624 |

### Key Results

- Mean mapper latency reduction: 81.60%.
- Cross-Encoder inference workload reduction: 98.02%.
- Mean mapper speedup: approximately 5.44x.
- Retrieval Cache hit rate: 74.42%.
- Reranker Cache hit rate: 73.68%.
- Mapping consistency between B1 and B3: 100%.
- Dual Cache measured wall time: 94.763 seconds.

These results apply to the evaluated development dataset and are not general production performance guarantees.

The B2 internal timing and script wall time differed substantially. The discrepancy was not reproduced in B3.

Raw benchmark summaries:

- [Standard and Evidence-Guided](docs/benchmark-v131/sysmon_full_benchmark_v131.summary.json)
- [Retrieval Cache](docs/benchmark-v131/sysmon_retrieval_cache_benchmark_v131.summary.json)
- [Dual Cache](docs/benchmark-v131/sysmon_dual_cache_benchmark_v131.summary.json)

### Mean Mapper Latency

```text
B0 Standard Reranking     11.961 s  ####################
B1 Evidence-Guided         8.313 s  ##############
B2 Retrieval Cache         3.662 s  ######
B3 Dual Cache              2.201 s  ####
```

### Cross-Encoder Inference Workload

```text
B0 Standard Reranking     860 pairs
B1 Evidence-Guided         57 pairs
B2 Retrieval Cache         57 pairs
B3 Dual Cache              17 pairs
```

### End-to-End Case Studies

Both network and endpoint alerts were successfully processed using the same n8n test workflow.

| Property | Sysmon | Suricata |
|---|---|---|
| Observed behavior | Password policy query | Automated HTTP probe |
| Primary technique | T1201 | T1595 |
| Technique name | Password Policy Discovery | Active Scanning |
| Mapping score | 0.669691 | 0.816 |
| Retrieved candidates | 20 | 20 |
| Evidence-valid candidates | 1 | 5 |
| Evidence filtering | 95% | 75% |
| AI classification | Uncertain | Suspicious |
| AI risk level | Low | Low |
| Degraded modes | None | None |
| AI processing | Success | Success |

The Sysmon case also demonstrated variation between repeated DeepSeek classifications: benign and uncertain.

The MITRE mapping remained consistent, while the LLM contextual assessment varied.

An ATT&CK technique match does not independently establish malicious activity.

### Docker Deployment

The upgraded mapper is located in `data/mitre-mapping-dev`.

The original mapper is retained for compatibility and comparison.

The following commands assume that the required services are running and the v1.3.1 Qdrant index has already been prepared.

```bash
cd data

docker compose --env-file mitre-mapping/.env   -f docker-compose.yaml   -f docker-compose.sysmon.yaml   build mapper-api

docker compose --env-file mitre-mapping/.env   -f docker-compose.yaml   -f docker-compose.sysmon.yaml   up -d --no-deps mapper-api
```

Check mapper health:

```bash
curl http://localhost:8000/health
```

Expected Qdrant collection: `attack_techniques_v131`.

Expected indexed techniques: 26.

### Mapper Configuration

| Variable | Value |
|---|---|
| QDRANT_COLLECTION | attack_techniques_v131 |
| MAPPING_MODE | independent |
| RERANK_MODE | evidence_guided |
| LOCAL_FALLBACK | false |
| RETRIEVAL_CACHE_ENABLED | true |
| RETRIEVAL_CACHE_SIZE | 512 |
| RERANKER_CACHE_ENABLED | true |
| RERANKER_CACHE_SIZE | 512 |
| SINGLEFLIGHT_ENABLED | false |
| REQUEST_TIMEOUT | 180 |

### n8n Workflow

The unified workflow contains:

1. Raw IDS Alert.
2. Normalize Alert v1.3.
3. Build Alert Context.
4. Map to ATT&CK.
5. Prepare DeepSeek Request.
6. Analyze with DeepSeek.
7. Parse DeepSeek Analysis.
8. Build Database Output.
9. Respond to Webhook.

### Implementation Status

- [x] Suricata network monitoring
- [x] Windows Sysmon endpoint monitoring
- [x] Multi-source normalization
- [x] Endpoint ATT&CK knowledge base
- [x] Independent MITRE mapping
- [x] Evidence-Guided Reranking
- [x] Retrieval Cache
- [x] Reranker Cache
- [x] Docker mapper deployment
- [x] n8n integration
- [x] DeepSeek multi-source analysis
- [x] Sysmon replay-based functional test
- [x] Suricata replay-based functional test
- [ ] Live production alert forwarding verification
- [ ] Independent dataset evaluation
- [ ] Persistent analysis result storage

### Research Limitations

- The knowledge base covers only 26 selected ATT&CK techniques.
- The endpoint evaluation focuses primarily on Sysmon Event ID 1.
- Reference labels were constructed from development command semantics rather than independently annotated attack ground truth.
- Cache effectiveness depends on repeated queries.
- The experiments measure mapper latency rather than complete workflow latency.
- Full network regression evaluation has not been completed.
- LLM assessments may vary across repeated requests.
- Production alert forwarding remains unverified.
- The final workflow node returns JSON but does not yet persist analysis results in a database.
- Alert Storm management and Linux Auditd integration are outside the current release scope.

### Security Notice

This project is intended for authorized security research, education, and defensive monitoring.

Do not commit API keys, credentials, private certificates, raw personal telemetry, Docker runtime volumes, or unreviewed datasets.

Automated mapping and LLM assessment should assist rather than replace human security analysis.
