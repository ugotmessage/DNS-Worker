# 雙網域部署（第一批安全強化，待驗收）
保留目前資料庫，不重新部署第二套服務。灰雲 DNS 直接到 Nginx 443；橘雲管理端經 Cloudflare Access + Tunnel 到僅 loopback 的 Nginx 10081，再共用 10080。即使灰雲暴露來源 IP，管理端也不接受公網直連。Tunnel 僅代理管理面，不增加 DoH 延遲。

## 1. 設定與遷移
先備份 SQLite 與設定。以實際兩個不同子網域取代範例（不必購買新網域）：
```ini
PUBLIC_DOH_ORIGIN=https://nsx7.example.com
ADMIN_WEB_ORIGIN=https://nxm7.example.com
HYBRID_ALLOW_LEGACY_TOKENS=false
```
放入 Compose 同目錄的 .env（不得提交真實憑證/Token）。使用標準 443 且不要在 origin 末尾加斜線；兩個 origin 必須同時設定且為不同 HTTPS origin；未設定兩者則維持舊單網域模式。設定錯誤會拒絕 HTTP 請求。不要把 origin 配置加入 CDN cache。

新建/重發 Access Point 改用 26 字元 z-base32 Token。既有 5–12 字元 Token 在雙網域預設拒絕；請在切換前先更新設備 Token、保存新設定，切換後重新下載描述檔。必要時短暫設 HYBRID_ALLOW_LEGACY_TOKENS=true 作遷移，完成即改回 false。即使開啟遷移模式，公開端只允許目前綁定 Profile 的 Access Point；不接受 Profile ID 或未綁定 Token。公開 DoH 每次查 DB 驗證憑證，DB 錯誤不做匿名 fallback；這會增加本地 SQLite 查詢，需量測延遲。已授權後的 DNS pipeline 內部上游 fail-open 尚未全面關閉，另列後續驗收。

## 2. 代理及證書
- 灰雲 A/AAAA 指向公網 IP，Nginx 使用客戶端信任的 TLS 憑證（不可使用僅 Cloudflare 信任的 Origin CA）。不公開 53/853/10080/10081。
- 管理端建立 Cloudflare Tunnel public hostname，指向 http://127.0.0.1:10081（cloudflared 與 Nginx 同主機），Origin Request 的 HTTP Host Header 明確設為管理端域名。先建立 Cloudflare Access self-hosted application 並允許指定使用者，開啟 tunnel ingress 的 Access JWT 驗證（team name + application audience），禁止 bypass policy。管理端不再使用直接指向來源 IP 的 A record。
- deploy/hybrid/nginx.conf.example 放在 nginx http context，依實際域名、證書路徑調整。須移除同名舊 vhost，確認 IPv4/IPv6/default server 均不可由公網取得管理面；如 Nginx 已有 443 listen/http2 設定，依版本合併。直接對管理域名 TLS 拒絕；Tunnel 本機 listener 固定 Host，不將 Token URL 寫進 access log。確認上游其他 proxy 也不記錄憑證。請執行 nginx -t。
- 先用管理端登入，關閉公開註冊；本地 Console 初始化不得暴露至外網。不要給 DNS hostname 配置任何管理 API 或 SPA fallback。
- 目前僅 DoH；Linux 自動安裝腳本、Android DoT 在雙網域模式停用，Linux 手動使用 DoH URL。Windows/browser/iOS/macOS/RouterOS 使用公開 DoH URL。

## 3. 容器限制（選用 overlay，先準備資料）
```sh
docker compose -f compose.local.yaml up -d --build
# 在停機備份之後，確認 persistent volumes 可由 UID/GID 10001 存取。
# 測試以非 root 啟動、持久化與備份後才套用：
docker compose -f compose.local.yaml -f deploy/hybrid/compose.hardening.yaml up -d --build
```
非 root、root filesystem 唯讀、cap_drop、no-new-privileges、PID/記憶體限制。既有資料卷 ownership 需由管理員安全調整，原專案更新/重啟/快照功能可能需要額外可寫路徑；若啟動失敗應檢查權限，不可直接 chmod 777 或開 privileged。overlay 尚未實機驗證。另以 VM/防火牆限制容器出站至內網、主機服務與 metadata IP（包含 IPv6）；Compose 本身不等於網段隔離，必要的 DNS bootstrap、NextDNS HTTPS 與管理端 tunnel 需獨立允許。避免用 DNS Worker 作為它自身的唯一 bootstrap resolver。

## 4. 驗收（未完成不應視為正式對外安全）
- npx tsx test/test_hybrid_routing.ts；npm test、npm run test:serverfull、npm run build:serverfull。
- 未知、未綁定、撤銷、舊 Token、DB 故障不可得到 DNS answer；GET/POST DoH 真實解析、TTL、日誌與上游失效行為。覆核其他原專案 token 長度限制及 profile key 相容性。
- 灰雲所有 /api、/login、/assets、/setup.sh、任意 Host、編碼路徑應拒絕；橘雲未登入 Access 不可取得後端，公網直連即使知道 Host/SNI 也不得進管理面；管理端 WebSocket 正常。
- Apple 描述檔 ServerURL、Windows DoH IP 與 URL、RouterOS、瀏覽器設定皆指向灰雲，且舊描述檔切換 Token 後需重新安裝。
- 容器 non-root/唯讀、重啟後資料、快照、出站隔離、反代限流、惡意請求及套件漏洞掃描。強化不是完整 RCE 安全審計。
