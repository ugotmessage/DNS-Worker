# DNS 效能研究：基準與方法

研究分支 `research/dns-performance`；不部署、不修改正式服務、不合併 main。

效能基準使用 `6e6f9e2d98eb66f86fc25398d48632d82ff5156c`，即 PR #2 `feat/hybrid-doh-hardening` 的資安基線。研究分支原起點 `a3e06489` 是 PR #1；為避免把省略逐次 Token 驗證所得的速度當成最佳化，先將研究分支快轉到 PR #2，再做所有 A/B。這不代表 PR #2 已合併 main。

## 測試環境與邊界

- 同一台 Linux 主機的獨立、用後即刪容器：Bun 1.4.5，限制 1 CPU、512 MiB、256 PIDs，唯讀程式碼，獨立 tmpfs SQLite 與完整 migrations，無正式資料卷、無公開監聽埠。
- HTTP/2 TLS loopback 入口使用專案測試憑證；上游 NextDNS 使用正式 CA 驗證。合成 AP，26 字元隨機 Token，每次請求查 DB；日誌保留 7 天，`skip_log_on_pass=false`。
- 記憶體快取維持 20,000 筆、300 秒上限。冷快取使用唯一 `example.com` 子域；熱快取先真實暖機。NXDOMAIN 是合法結果，SERVFAIL／REFUSED 視為錯誤。
- 每場景 100 次、3 trials、併發 1/16/64；直接 NextDNS 分別測每次新連線及重用連線；Worker 冷／熱快取、本地 BLOCK。完整單次延遲、平均、P50/P95/P99、QPS、錯誤、CPU/RSS、命中數、逐次 Token SQL、stage 時間及落盤日誌數保存在 JSON。
- CPU 為單核心百分比；RSS peak 為場景期間定時取樣峰值，並非 kernel 精確高水位。DB 時間只計同步 SQLite 呼叫，不把並行 await 等候重複累加。Bun 不提供 Node DNS PerformanceObserver 資料，`observable=false`；0 不代表沒有 DNS 查詢。
- 用戶端時延窗不包含場景後等候背景 GeoIP 與日誌排空；日誌另行核對。小樣本 P99 不代表長期 SLA。
- 正式網站路徑僅低頻合成查詢觀察，版本為原有正式修補版本，與實驗基準不同，不能當作最佳化 A/B。公網是區網經公開 IP 回連，並非手機行動網路；尚無外部探針測量跨 ISP／行動網路。

## 執行

先 `npm ci --ignore-scripts`、`npm run db:generate-migrations`。依 `scripts/research/README.md` 執行。以環境變數提供 NextDNS endpoint，切勿把真實 URL／Token 寫進命令紀錄或報告；結果只留 hostname。Docker 使用相同 Bun runtime 映像、限制與合成 fixtures；Node 診斷僅補充 HTTP/2 路徑。

## 預先獨立驗證的現象

`results/baseline-transport-probe.json`：Node 26 的 HTTP/2 冷突發 C16/C64 分別建立 16/64 個 session，而不是共用一個。128 次 forward 查詢出現 129 次 DNS 觀測；直接使用有安全 lookup 的 HTTP/2 pool 則重用時只需建立連線的解析。驗證在 `onFetchStart` 前，現有 `upstream_fetch` 不含它，必須一起讀 `upstream_prepare`。

`results/baseline-transport-bun.json`：Bun 的獨立安全預解析 P50 約 8.42 ms，P95 約 18.79 ms；Node 同項 P50 約 0.91 ms。這不能單憑程式碼猜測，需以正式 runtime 為主。Bun forward 主要走 HTTP/3，不能將 Node 的 H2 session 風暴直接當成當下正式 H3 延遲的根因。

`results/network-observation.json`：同一用戶端、20 次重用連線平均：NextDNS 6.51 ms，Worker 區網 TLS 18.28 ms、公網回連 20.62 ms。差值是整條路徑觀察，包含應用、反代、網路與不同 cache 狀態，不是單一因子的因果證明。

待完整基準與優化比較見後續報告；本文件保留原始量測邊界，不能把漏記日誌的熱快取當作合格目標。

## 完整基準觀察

完整 45 場景：`results/baseline-bun.json`，每場景 100 次、3 trials。Worker 全部零錯誤、每次查詢都有 Token SQL。冷快取與 BLOCK 都完整落盤；**熱快取共 900 次全部漏記日誌**，因此該熱路徑數據僅為缺陷參考，不是可接受的效能成果。封包 TTL 遞減回歸也在原始版本失敗。

原完整報告的「直接上游＋併發＋每次新連線」有測試器錯誤：舊 client 會在另一請求握手時關閉共用 session，不能將錯誤率歸因 NextDNS。修正為每請求獨立 session owner 後重跑全部直接上游場景，**以 `results/baseline-direct-corrected-bun.json` 為準**；保留原始報告作稽核。其他 Worker 場景不使用該 direct client，故不受影響。

離線故障重現：64 個同時 `getSession` 產生 64 個 session；100 個同 IP GeoIP enrichment 產生 100 個 provider fetch。這些是計數證據，不將測試器的受控延遲當作真實網際網路延遲。
