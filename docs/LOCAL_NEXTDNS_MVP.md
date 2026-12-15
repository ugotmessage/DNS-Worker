# 本地優先 NextDNS 相容使用流程

## Phase 0：原始碼盤點（2026-12-15）
基準 main: 58543e73ea885a2cb4350f0583f23a2163cb1585。
上游已具備 Serverfull（Node/Bun）、Dockerfile、File SQLite、React/Blueprint/Tailwind、多語系、Access Points、Setup、Apple mobileconfig、Windows/Android/瀏覽器設定指引、Rules、Logs/WebSocket、Analytics、登入及策略設定。保留原架構，不重寫前後端。
- 設定上游：web/src/views/SettingsView/components/UpstreamCard.tsx，支援自訂 DoH。
- Apple 描述檔：web/src/utils/mobileconfig.ts，SetupTabs 提供下載。
- DNS 回應快取：src/pipeline/cache.ts，記憶體容量 20,000、最長 300 秒；須維持 TTL 與策略隔離，不永久快取 IP 或將 NXDOMAIN 當作封鎖。
- 未綁策略的 Access Point 和上游錯誤存在 fail-open 路徑；對外公開之前須驗證是否符合封鎖需求，尤其 DB 故障及撤銷設備情境。
- 上游授權 AGPL-3.0；保留授權與原作者資訊。

## Phase 1：本地啟動
從本分支執行：
```sh
docker compose -f compose.local.yaml up -d --build
docker compose -f compose.local.yaml ps
docker compose -f compose.local.yaml logs --tail=100
```
本機 HTTP 管理頁 http://127.0.0.1:10080 僅供初始檢查，不應輸入正式憑證或安裝加密 DNS 描述檔。預設停用傳統 DNS、DoT 及內部 TLS，避免公開無驗證解析器；既有 Nginx/Caddy 必須終止可信任 HTTPS，再轉發到 127.0.0.1:10080。若代理在另一容器，需改用隔離 Docker 網路，不要直接發布所有介面。

反代需正確轉發 Host、X-Forwarded-Proto、X-Http-Version，以及 WebSocket Upgrade；參考 docs/src/content/docs/deployment/serverfull.md。公開前先以可信任 HTTPS 完成管理員初始化、停用公開註冊，管理面限制在 VPN/可信任 IP，DoH 裝置端點才對外放行。避免代理、CDN 或日誌記錄帶有裝置 token 的 URL；DoH 請求與管理 API 不經 CDN 快取。設流量限制、來源防火牆與 TLS；驗證未知/撤銷 token 不得提供對外解析。未通過測試不要開放公網。Android DoT 需另外配置 wildcard DNS/TLS、853，非此 Compose 的已交付功能。

## 設定 NextDNS 和設備
1. 登入管理後台，建立策略（Profile），在設定頁輸入自己的 NextDNS 設定 ID，按「使用 NextDNS」再儲存。自訂完整 DoH URL 仍可直接輸入。勿提交真正 ID、裝置 token、TLS 私鑰。
2. 建立獨立 Access Point（iPhone / Mac / PC 等），綁定該策略；不要使用未綁定端點。
3. 透過正式 HTTPS 網址開啟 Setup，選擇設備，下載 Apple .mobileconfig，或複製 Windows / 瀏覽器 DoH 設定。描述檔內含設備憑證，應妥善保管；文件名稱不再包含 token。
4. 在 Rules 設定黑白名單，從 Logs 查看查詢，Analytics 查看統計。DNS 只能辨識網域與設備，不能可靠辨識發出請求的 App。自訂白名單不代表能覆蓋 NextDNS 的上游封鎖。

## 驗收（尚未執行）
- [ ] 依原始 lockfile 安裝，執行 npm test、npm run test:serverfull、npm run build:serverfull、npx tsx test/test_nextdns_setup.ts。
- [ ] Docker build / 啟動 / 重新啟動後 SQLite、規則、接入點與查詢資料持續存在。
- [ ] 可信任 HTTPS 透過反代正常登入、WebSocket 與 GET/POST DoH；Apple 描述檔在 macOS/iOS 實機可安裝及解析，HTTP 不可下載。
- [ ] NextDNS ID 儲存後實際使用該 URL；mock upstream 計數證明同一策略的相同查詢在 TTL 內只送必要上游請求；跨策略、TTL 到期、規則變更、DNS ID 不串用。
- [ ] 本地封鎖不送上游；上游封鎖與本地封鎖可區分，不能把所有 NXDOMAIN 視為封鎖；未知/撤銷 token、未綁定策略及 DB 故障行為明確，不允許公開濫用。
- [ ] 實際裝置的查詢可依 Access Point 過濾，規則變更立即生效，保留期限及刪除正常。

## 後續開發
P0：確認快取命中、上游請求/失敗量、延遲 p50/p95、封鎖來源、日誌與設備統計；補齊精確網域查詢/封鎖原因、從日誌快速加黑白名單及安全的設備撤銷。對外服務安全驗收後，再採樣 7–30 天，計算本地儲存與 CF 請求/D1 寫入成本。不得以持久化無限 TTL 換取額度。
P1：首次出現網域、即時監控工作階段、Android DoT（獨立 TLS）、匯出/備份、按設備切換策略。
P2：評估 Cloudflare Workers 遷移，保留原有 serverless 模式及跨環境測試。暫不開發 SaaS、多租戶收費。
