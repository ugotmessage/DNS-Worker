# DNS-Worker 效能研究結果

研究分支：[`research/dns-performance`](https://github.com/ugotmessage/DNS-Worker/tree/research/dns-performance)。所有變更僅在研究分支；**沒有部署正式服務，也沒有合併 main 或 PR #2**。

已完成基準、實際 profiling、分項 A/B、程式修改、持續負載及資安／功能回歸。主要結論：**單查詢熱快取的平均與 P50 已比直接 NextDNS 快；未命中有明顯改善，但仍有額外開銷；持續高併發尚未達到直接 NextDNS 的效率。**

## 最重要的結果

下表是同一 Linux/Bun 1.4.5、1 CPU/512 MiB 容器條件，每列 300 次合成查詢（100 × 3 trials），單位 ms。QPS 為總請求／總測量時間；P50/P95/P99 合併原始 samples 計算，沒有取各 trial percentile 的平均。

| C1 情境 | 平均 | P50 | P95 | P99 | QPS |
|---|---:|---:|---:|---:|---:|
| NextDNS，重用批次 | 3.42 | 3.06 | 4.15 | 5.51 | 283.24 |
| Worker 正向未命中，原始 | 13.09 | 11.76 | 18.08 | 23.20 | 75.43 |
| Worker 正向未命中，最終 | 7.00 | 5.90 | 9.60 | 25.88 | 137.03 |
| Worker 熱快取，最終 | 2.51 | 1.81 | 2.80 | 35.14 | 356.37 |
| Worker 本地 BLOCK，最終 | 2.27 | 1.71 | 3.02 | 17.27 | 415.40 |

正向未命中 P50 改善 **49.8%**；最終熱快取 P50 **1.81 ms**。正向未命中仍比同場 NextDNS 多約 **2.83 ms**，因此不宣稱未命中已與直接 NextDNS 一樣快。熱快取尾延遲也未全面優於直接上游。

![DNS performance comparison](performance.svg)

正向未命中實驗以 research wrapper 拒絕答案快取 publication，兩邊查詢相同四個正向網域；SSRF、逐次 AP 驗證、過濾、TTL 與日誌維持正常。熱快取使用真實暖機的 `example.com`。直接重用批次中的第一筆可能包含 TLS 建連，故不是純 TLS-warm SLA；原始逐筆 samples 可重算。

## 真正找到並修改的瓶頸

1. **每次轉發重複預解析**：Bun 單獨安全檢查 P50 約 8.42 ms。只在有實際 connect-time IP 驗證的 Serverfull H2/H3 pool 移除重複工作；每次仍檢查 URL，新連線仍檢查全部解析 IP。沒有停用 SSRF，也沒有加入可過期的正向安全 IP 快取。
2. **H2 冷突發重複建連**：C64 原來建 64 個 session，修正後 1 個；避免 stale close/error 誤刪 replacement，並處理 shutdown 中的 pending connect。H3 原本已有共用 pending connect。
3. **公開 AP 的通用 SQL**：原始 UNION／profile fallback／排序占修正後 CPU profile 最大單一 self node，492/2581 samples（19.06%）。改用即時的 AP token 唯一索引 + bound profile INNER JOIN，只讀 identity。**每筆依然查 DB**；沒有 credential cache。
4. **GeoIP 及快取 publication**：100 個同 IP 並行 enrichment 原來 100 次 provider fetch，現在 1 次；快取不再等 GeoIP 完成，並先捕捉尚未清零的查詢變體。沒有關閉 enrichment 或日誌。

詳細堆疊、DB query plan、原始 profile、權限與計時邊界見 [瓶頸分析](ANALYSIS.md)。

## 不能省略的正確性修復

原始安全基準的 **900 次熱快取全部漏記日誌**，快取回應 wire TTL 也沒有遞減。原始熱快取速度只是有缺陷的參考，不能當成合格功能基線。

最終版本每次 cache hit 仍記錄 query log，保持 E2EE／零保留政策；TTL0 不快取，負快取使用 SOA TTL/MINIMUM，各 RR TTL 隨時間縮短且保留 OPT flags。完整 query semantics（排除 transaction ID）加入 salted key digest，區分 CD／DO／EDNS／QCLASS、profile 與 client ECS bucket。設定失效也阻止尚未完成的 publication 復活舊政策。增加完整日誌的成本沒有被藏掉。

最後交叉檢查另修正混合 RR 的 TTL：較長 RR 不再被記憶體的共同到期時間壓平，負回應 SOA 先套用 MINIMUM 再遞減。新增跨 TTL 的 API 整合回歸，並重跑完整效能矩陣；先前結果保留為 `pre-per-rr-*`，v1 patch 僅用於重現歷史 AP SQL A/B。

## 全情境基準與最終版本

每情境每併發 300 次。原始與最終均使用 PR #2 的逐次驗證安全語意；冷快取是唯一合成子域，通常為 NXDOMAIN。這張表**不是**與正向 NextDNS 相減的同 payload 比較。CPU 是一核心百分比，RAM 是 Worker 取樣 RSS 峰值 MiB。整個容器 quota 包含 benchmark client 與 server。

| 情境 | C | P50 原始→最終 | P95 原始→最終 | 最終 QPS | CPU | RAM | 錯誤 | 命中率 | 日誌落盤 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 冷快取（NXDOMAIN） | 1 | 15.56 → 8.17 | 22.31 → 10.95 | 111 | 48.9% | 84.9 | 0/300 | 0% | 300/300 |
| 熱快取 | 1 | 1.67 → 1.81 | 2.49 → 2.80 | 356 | 84.4% | 85.4 | 0/300 | 100% | 300/300 |
| 本地 BLOCK | 1 | 1.80 → 1.71 | 2.88 → 3.02 | 415 | 78.2% | 85.0 | 0/300 | 0% | 300/300 |
| 冷快取（NXDOMAIN） | 16 | 29.70 → 35.23 | 70.57 → 63.55 | 380 | 81.3% | 87.9 | 0/300 | 0% | 300/300 |
| 熱快取 | 16 | 15.62 → 15.11 | 62.04 → 41.83 | 776 | 98.6% | 86.9 | 0/300 | 100% | 300/300 |
| 本地 BLOCK | 16 | 20.05 → 15.70 | 65.09 → 56.20 | 628 | 85.5% | 87.7 | 0/300 | 0% | 300/300 |
| 冷快取（NXDOMAIN） | 64 | 117.32 → 91.46 | 144.90 → 144.81 | 511 | 85.2% | 89.0 | 0/300 | 0% | 300/300 |
| 熱快取 | 64 | 53.72 → 42.58 | 76.41 → 67.87 | 981 | 91.2% | 86.4 | 0/300 | 100% | 300/300 |
| 本地 BLOCK | 64 | 57.58 → 46.62 | 89.24 → 123.42 | 693 | 83.3% | 88.5 | 0/300 | 0% | 300/300 |

NextDNS 遠端 CPU/RAM 無法觀測，原始 JSON 的 direct-client counters 是測試端資源，不能當成 NextDNS 伺服器資源。表中原始 hot path 缺日誌，不能用它否定補齊功能後的必要成本。重用連線與每次新連線的直接上游完整表在 [comparison.csv](results/comparison.csv)。

## 分項 A/B

### Transport：Bun 原生 H3 優先與 H2 後備

每 mode/C 128 次；屬探索性單次 run，不能當長期 SLA。前兩欄為實際 forward（主要 H3），後兩欄刻意單測 H2 pool。

| 變體 | Forward C1 P50 / P95 ms | H2 C64 sessions | H2 C64 P95 ms |
|---|---:|---:|---:|
| 基準 | 10.14 / 15.54 | 64 | 322.24 |
| 只修 H2 pool | 9.04 / 12.76 | 1 | 59.58 |
| 只整合安全驗證 | 4.49 / 5.91 | 64 | 274.95 |
| 兩者合併 | 3.63 / 5.02 | 1 | 52.76 |

**不能只套用 validation-only。** Node H2 在單獨移除預解析後，冷突發會同時穿過未共用的建連流程而產生 64 sessions，C64 P95 約 180 ms；合併 pool fix 後約 60 ms。可檢查 [Node 原始結果](results/ab-validation-only-node.json)、[合併結果](results/ab-combined-node.json)。所有 transport 探針零錯誤；DNS PerformanceObserver 在 Bun 不可用，0 不能解讀為沒有 lookup。

### 逐次驗證 SQL：相同功能、相同 harness

2 CPU/512 MiB、C64、1000 × 3 trials，兩邊都有完整日誌、相同的 TTL 與 transport/cache 修正（固定 v1 patch），唯一應用差異是公開 AP 查詢。不是用漏記日誌的版本當對照。

| 場景 | QPS 原查詢→專用查詢 | 提升 | P50 ms 原→新 | 新版日誌 |
|---|---:|---:|---:|---:|
| 熱快取 | 855 → 983 | 15.0% | 64.83 → 53.78 | 3000/3000 |
| BLOCK | 944 → 1092 | 15.7% | 63.53 → 53.19 | 3000/3000 |

另以 5000 次 × 3 trials/mode、交錯順序的合成 SQLite microbenchmark 驗證。EXPLAIN 原來有 `USE TEMP B-TREE FOR ORDER BY`；專用查詢只搜尋 AP token 唯一索引與 profile covering index。參見 [Node micro A/B](results/auth-sql-node.json)、[Bun micro A/B](results/auth-sql-bun.json)。沒有改用 Token 快取。

### 持續負載與 CPU quota

AP SQL 優化前、相同功能，C64 每場景 3000 次：1→2 CPU quota 使熱快取約 445→863 QPS、BLOCK 約 485→938 QPS，12000/12000 日誌落盤、零錯誤，RSS <107 MiB。[原始比較](results/sustained-comparison.csv)。這是 quota 比較，不是 2 workers；client 也共用 quota。獨立 profiled run 證實 1 CPU 窗口大量 CFS throttling。**正式容器原本無 quota 且觀察到 throttled=0**，不能把該實驗限制誤判成正式環境問題。

## 區網與公網觀察

既有正式版本只做低頻合成查詢，沒有壓測或改設定：21 次／路徑，1 次首次連線 + 20 次重用。重用均值：NextDNS 6.51 ms、Worker LAN 18.28 ms、公網回連 20.62 ms，零錯誤。[原始結果](results/network-observation.json)。正式版本與研究基準不同，這是路徑觀察，不是部署 A/B；公網是 hairpin，不是行動網路跨 ISP 探針。

Split DNS 可讓區網的相同 hostname 指向內部 TLS edge，保留 hostname／憑證與同樣的授權路由；以現有架構應先評估 WEB edge，而不是直接指向沒有相同 TLS 端點的應用容器。本次觀察的 LAN/public 差距只有幾 ms，不能期待 Split DNS 消除主要應用開銷。**未修改任何 DNS／DDNS／Cloudflare／反代設定。**

## 資安、功能與建置驗證

- Node 回歸 **16/16**；Bun 回歸 **15/15**。逐項清單與執行時間：[Node](results/regressions-node.json)、[Bun](results/regressions-bun.json)。
- 已驗證未知／撤銷／解除綁定／重新綁定 AP、強格式 Profile Key 不可代替 AP、授權 DB 故障 fail closed；熱快取同樣必須重新驗證。
- 私網／混合 A/AAAA／IPv4-mapped IPv6／DNS rebinding、新建 H2 connect guard、strict-PQC 明文拒絕；Node/Bun 私網 canary 連線為 0。現有 HTTP/3／PQC 與 redirect 規則回歸保留。
- TTL0／高位 TTL／正向及 SOA 負快取／OPT／畸形封包；cache-hit 日誌、查詢清零後的變體、設定失效競爭、E2EE／零保留、profile/CD/DO/ECS 隔離。
- TypeScript typecheck 與 `build:serverfull` 通過；[建置紀錄](results/build-checks.json)。正式來源 commit、image、啟動時間未變的只讀稽核見 [audit](results/production-unchanged.json)。
- 發佈前以真實 endpoint URL、NextDNS path identifier 與 AP Token 做 exact-string scan；報告沒有真實 Token 或私人查詢紀錄。所有查詢均為合成 fixtures／公開範例網域。

## 可重跑與成果索引

[原始基準與方法](BASELINE.md)／[分析與安全設計](ANALYSIS.md)／[測試工具使用方式](../../../scripts/research/README.md)／[全部原始資料](results/)。

- Full harness：`scripts/research/run_harness.ts`（Node/Bun、嚴格 hybrid 路由、臨時 SQLite、日誌落盤核對）。
- Component A/B：`run_transport_matrix.py` 抽出固定安全基準，再個別套用 [patches](experiments/)；記錄 source hashes。SQL A/B：`profile_auth_sql.ts`。
- `summarize.py` 從逐筆 latency 生成 CSV；`run_regressions.py` 執行有 timeout 的回歸；`plot_results.py` 生成圖。
- 基準固定於 `6e6f9e2d`（PR #2 head），不是省掉逐次驗證的舊 main。研究起點與各測試快照見 [provenance](results/final-tested-source.json)。

原始 direct 並行 cold-connection 有測試器 ownership bug，已保留並明確標示無效列；更正資料在 `baseline-direct-corrected-bun.json`。後來修正 Bun benchmark client 的 timeout-listener 警告，並新增 app/cgroup 診斷；最嚴格的 AP SQL A/B 使用相同最終 harness。不要把不同 tool/runtime/CPU quota 的數據混成單一因果比較。

## 最終建議及未解問題

優先保留本研究的安全連線重用、專用即時 AP SQL、完整 cache-hit 日誌、TTL／隔離修復；不建議擴張 TTL、關閉日誌、快取 Token 或關閉 SSRF。研究碼已可檢閱，但沒有擅自進入正式服務。研究基於 PR #2 的強 Token 與雙網域預設；正式既有 legacy AP／iPhone、Mac 描述檔須先按 PR #2 遷移並驗證，不能假設直接換版就相容。

仍待解決：持續高併發的 CPU／HTTP adapter／日誌成本；隔離 benchmark client quota 後的長時間吞吐與尾延遲；不同使用者／大型規則資料集；真實外部 iPhone/Mac 網路、故障切換與長連線恢復。多 worker 需要獨立驗證 runtime/HTTP3、SQLite 競爭及跨 worker 失效通知，不能只開 workers 數就算完成。**尚未證明所有併發情境均比直接 NextDNS 更快，也不能保證未來永不故障。**
