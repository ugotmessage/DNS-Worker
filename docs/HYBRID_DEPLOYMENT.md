# 雙網域強化部署（PR2）

預設強制分離灰雲 DoH 與橘雲管理面，並在應用程式內驗證 Cloudflare Access 簽章。使用者目前要求先完成隔離驗證；正式 `.110`／WEB1／WEB2 的服務與設定保持不動，真實 Access／Tunnel 設定待建立。

驗證範圍、實際結果與未解決問題見 [安全稽核報告](security/PR2_AUDIT.md)。請先閱讀報告中的發布阻擋項目。

## 1. 強制架構

正式 Serverfull 啟動會呼叫 `assertSecureServerConfiguration()`。下列條件缺一即拒絕啟動：

| 變數 | 規則 |
| --- | --- |
| `PUBLIC_DOH_ORIGIN` | 必須是獨立 HTTPS origin，例如 `https://dns.example.com` |
| `ADMIN_WEB_ORIGIN` | 必須是另一個獨立 HTTPS origin，例如 `https://admin.example.com` |
| `CF_ACCESS_TEAM_DOMAIN` | 必須符合 `<team>.cloudflareaccess.com` |
| `CF_ACCESS_AUD` | 必須是 64 位十六進位 Access Application AUD |

兩個 origin 必須不同，且不可帶路徑。未設定雙 origin 時，路由器回 `503 Secure origins must be configured`；受保護的舊單網域模式已停用。

`HYBRID_ALLOW_LEGACY_TOKENS=true` 會讓 `hybridOrigins()` 與啟動檢查直接失敗。公開 DoH 只接受 26–32 字元字母數字 Access Point token。舊 5–12 字元 token 沒有遷移覆寫開關。設備必須先換成強 token 並重新安裝描述檔，才能把公開 DoH 打開。

Compose 對必要變數使用 `${VAR:?}`，空值無法啟動。`CF_ACCESS_BOOTSTRAP_EMAIL` 為可選；空值時首位管理員無法建立。

官方驗證說明：

- Cloudflare JWT：[Validate JWTs](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)
- `jose`：[panva/jose](https://github.com/panva/jose)
- Docker 命名空間與能力：[Docker Engine security](https://docs.docker.com/engine/security/)

這些連結說明協定與平台行為。本文件**沒有**對真實 Cloudflare Access 租戶做過 live 驗證。

## 2. 公開 DoH

公開 DoH origin 只接受：

- 路徑為單一 26–32 字元 token
- `GET` 且唯一查詢參數為合法 `dns`，或 `POST` 且 `Content-Type` 為 `application/dns-message`
- 其他路徑（SPA、`/api`、`/assets`、`/setup.sh`、legacy token、錯誤 Host／origin）一律 404

每次公開查詢都走 `ProfileModel.findBoundAccessPointByToken()`：以 `access_points.token` INNER JOIN 仍存在的 profile。未綁定、已撤銷、未知 token、把 profile key 當 token 使用，都回 404。這條路徑**不**使用憑證快取，也**不**走一般 `findByKey()` 的 UNION／profile-key fallback。

授權階段的資料庫失敗回 503，公開路徑不進入匿名或 emergency fail-open。授權成功後的上游解析失敗仍可能回 502；那是解析失敗，不是把未知 token 放行。

新建與重發 Access Point 使用 26 字元 z-base32 token。公開正則允許 26–32 的 `[A-Za-z0-9]`，與現行程式一致。

`deploy/hybrid/nginx.conf.example` 的公開 listener：

- 只把 `^[A-Za-z0-9]{26,32}$` 轉到後端
- 清掉 `Cf-Access-Jwt-Assertion`、Cookie、Authorization、CF 客戶端標頭
- 關閉 access log 與 proxy cache，回應加上 `Cache-Control: no-store`
- 其餘公開路徑回 404

灰雲公開憑證必須是客戶端信任的公開 CA。僅 Cloudflare 信任的 Origin CA 不能直接當公開 DoH TLS。

## 3. 管理面：Access JWT 與應用 RBAC

管理 origin 上，每一個到達 SPA、靜態資源、登入頁、API 與 WebSocket 的請求，都必須先通過 `authenticateCloudflareAccess()`。失敗回 403。應用程式只讀 `Cf-Access-Jwt-Assertion`，用 `jose` 以 RS256 驗證：

- issuer 固定為 `https://<CF_ACCESS_TEAM_DOMAIN>`
- audience 必須等於 `CF_ACCESS_AUD`
- JWKS 只從 operator 釘死的 `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs` 取得
- 拒絕 JWT 內的 `jku`／任意 issuer URL
- 必要 claims：`exp`、`iat`、`iss`、`aud`；`maxTokenAge` 24h；時鐘容差 0
- JWKS 失敗、redirect、過大或空金鑰集時 fail closed

Access 通過之後，應用仍做自己的 session／角色檢查：

- 未登入且非公開 API 回 401
- `/api/admin/*` 以 `RBAC.isAdmin()` 要求 `admin`，否則 403
- 日誌 WebSocket 需要有效 session，並核對 `Origin`
- `getCurrentUser()` 每次請求重讀 session／使用者；撤銷與角色變更立即生效
- Turso SELECT 快取明確排除 `access_points`、`sessions`、`preauth_sessions`、`users`、`user_log_keys`

管理 origin **不**提供公開 DoH，也不提供 `/setup.sh`。公開 DoH origin **不**提供管理面。即使知道管理 Host／SNI，公網直連也不得進入管理 listener。

管理面建議經 Cloudflare Access + Tunnel。Tunnel 只服務管理面，不增加公開 DoH 延遲。真實 Access 政策、AUD 與 tunnel 必須先在隔離環境建立並驗證，再考慮正式切換。目前沒有 live Access 證據。

## 4. 註冊與首位管理員

空白資料庫時，首位使用者角色為 `admin`。建立條件是：請求已通過 Access JWT 驗證，且 JWT `email`（不分大小寫）等於明確設定的 `CF_ACCESS_BOOTSTRAP_EMAIL`。沒有這兩個條件時，`POST /api/auth/signup` 回 `403 registration_disabled`，`GET /api/auth/config` 的 `registration_enabled` 為 false。任意已登入 Access 使用者都不能自動成為首位管理員。

已有使用者之後，一般註冊只有在系統設定 `registration_enabled` 為字串 `'true'` 時才開放。營運上應保持關閉，由管理員在確認帳號後再決定是否開啟。

`0085_secure_registration_default.sql` 會在新庫及升級時關閉一般註冊，覆蓋歷史 `0051` 的開放預設。首位管理員只可由指定的已驗證 Access 身分建立；之後如需一般註冊，由管理員明確啟用。普通使用者的 INSERT 會再次原子檢查註冊開關與配額，避免設定檢查後的競態。這項 migration 不修改帳號、Token 或加密資料。

## 5. 持久 JWT 與 KEK

Serverfull 以 `getOrInitPersistentJwtSecret()` 讀取資料目錄下的 `.jwt_secret`：

- 已存在且強度足夠（非 placeholder、至少 32 字元、一般檔、Unix mode 0600）時沿用
- 弱密鑰、placeholder、損毀、權限過寬或無法讀取時啟動失敗
- 只有檔案確實不存在時才以 `O_CREAT|O_EXCL` 建立新密鑰
- 讀取失敗時**不會**覆寫既有檔案

離線遷移同樣拒絕在已有資料庫但缺少強持久密鑰時「幫忙」重產。KEK 信封加密列、Access 相關密文與 snapshot 都綁在既有密鑰上。`JWT_SECRET`／KEK **不能**盲目輪替；必須先有明確的金鑰遷移程序。`.env.serverfull` 裡的 `KEK_v1` 是選填範本，Compose 預設**沒有**注入真實 KEK。

## 6. 同主機與多主機拓撲

預設 Compose 只把 HTTP 發布到主機 `127.0.0.1:${DNS_WORKER_LOCAL_PORT:-10080}`。guard 的 INPUT 只接受 loopback 與 Docker bridge gateway 連到 TCP 10080。

### 6.1 同一主機：cloudflared 與 Nginx

範例 `deploy/hybrid/nginx.conf.example` 假設 Nginx 與容器在同一主機：

1. 公開 443 只代理 DoH 路徑到 `http://127.0.0.1:10080`
2. 管理 hostname 在公開 443 上 `ssl_reject_handshake`
3. 管理 listener 綁 `127.0.0.1:10081`，只有本機 `cloudflared` 可達
4. 該 listener 固定管理 Host，並把 `X-Http-Version` 設為客戶端協定，供 `MIN_HTTP_VERSION` 判斷
5. 公網 port forward **不得**包含 10081

### 6.2 `.110` 多主機：WEB1／WEB2

既有正式拓撲是：DNS Worker 在 `192.168.99.110`，設定權威在 WEB1（`192.168.99.127`），公開邊緣在 WEB2（`192.168.99.121`）。這套正式環境在本次隔離研究中保持不動。

若之後要在多主機架構使用本棧，遠端反向代理**不能**把 upstream 寫成自己的 `127.0.0.1`，也**不能**對整個 LAN 開放管理或後端埠。必須另行設計一條窄閘道，例如：

- 容器仍只聽主機 loopback 10080
- 主機上另開專用橋接埠，僅允許指定來源（例如既有 WEB1／WEB2 位址）連入
- 以獨立 nft／防火牆規則限制該埠，其餘來源拒絕
- 橋接只做受控轉發到 loopback，並覆寫信任的 client／Host／HTTPS／HTTP version 標頭

既有 `.110` 曾使用受限 LAN 橋 `10081 → 127.0.0.1:10080`，並只允許 WEB1／WEB2。那是正式環境既有設計，**不是**本次隔離驗證的產物，也沒有被這份文件改寫。把遠端 Nginx 直接指到容器 loopback、或把 10080／10081 對 `192.168.99.0/24` 全開，都不是可接受的預設。

Compose 的 `TRUSTED_PROXIES` 為 loopback 加上 Docker bridge gateway。遠端代理經主機 NAT 之後，應用看到的 socket 來源通常是 gateway，而不是遠端主機 IP。轉發標頭是否被信任，取決於這條路徑是否仍落在 loopback／gateway。多主機切換前必須在隔離環境量測，不可憑文件假設。

## 7. 預設 Compose 與 egress guard

預設棧是單獨的 `compose.local.yaml`。它**強制**啟動 `egress-guard`，應用以 `network_mode: service:egress-guard` 共用該網路命名空間。沒有獨立的「先跑未強化容器再套 overlay」步驟。

`deploy/hybrid/compose.hardening.yaml` 是相容 overlay，用來重述 UID 10001、唯讀根、`cap_drop: ALL`、`no-new-privileges` 與共用命名空間。預設啟動命令為：

```sh
docker compose -f compose.local.yaml up -d --build
```

相容 overlay 與預設檔使用相同的有限初始化能力清單。一般部署只需預設檔；不要建立取消 guard 或權限檢查的 override。

### 7.1 應用容器

- UID／GID `10001`
- 唯讀根檔案系統
- `cap_drop: [ALL]`
- `no-new-privileges:true`
- `/tmp` tmpfs：`nosuid,nodev,noexec`
- PID／記憶體上限
- 資料卷 `/var/lib/dns-worker` 可寫
- 設定卷 `/etc/dns-worker` 唯讀
- guard marker 卷 `/run/dns-worker-guard` 唯讀
- 不掛 `docker.sock`，不使用 `privileged` 或 host network
- 關閉容器內 UDP／TCP DNS、DoT、HTTPS

啟動前 preflight 要求：非 root、UID 10001、能力全空、`NoNewPrivs=1`、根檔案系統唯讀、marker 存在且 root-owned `0444`、netns inode 相符、資料目錄 `0700`、既有 DB／JWT 檔 `0600` 且屬 10001、設定掛載唯讀、雙 origin 與 Access 設定格式正確。失敗則不 `exec` Bun bundle。

應用 healthcheck 用 `PUBLIC_DOH_ORIGIN` 的 Host，對 loopback 請求不可能存在的 26 字元 token。健康狀態只接受 404；200 或 503 都視為失敗。探針不打管理 origin。

### 7.2 Guard

Guard 映像最後的 `USER` 是 `0:0`，因為安裝命名空間 nftables 需要有限的 root 啟動窗口。Compose 只加回 `NET_ADMIN`、`SETUID`、`SETGID`、`SETPCAP`。entrypoint 在安裝規則、刪除舊 marker、原子發布新 marker 之後，以 `setpriv` 降到 UID 10001，清空 inherited／ambient／bounding capabilities，啟用 `no-new-privs`，然後 `sleep infinity`。之後 PID 1 不再保留 `NET_ADMIN`。

`deploy/security/Dockerfile.guard` 含範圍限定、到期日 2027-01-31 的 Trivy 例外：

```dockerfile
# trivy:ignore:DS-0002:exp:2027-01-31
USER 0:0
```

這只覆蓋「映像最後 USER 是 root」這項檢查。執行期仍必須在 nft 安裝後降權。本機與第二次 GitHub 檔案／設定掃描已確認此精確、限期例外生效；它不豁免映像 CVE 掃描。

Marker 內容綁定 `/proc/self/ns/net` 的 inode。應用與 guard healthcheck 都核對該 inode、root 擁有者與 `0444`。Guard healthcheck 以 Compose 服務使用者執行，檢查 PID 1 已是 10001 且能力為空，降權後**不**呼叫 `nft`。

### 7.3 出站政策

Guard 的 bootstrap DNS 使用 Quad9：`9.9.9.9` 與 `149.112.112.112`。OUTPUT 預設 drop，先丟棄私網、保留位址、CGNAT、link-local、metadata、multicast、IPv4-mapped IPv6、NAT64、6to4 與其他特殊用途目的地，再允許：

- 僅上述兩個 Quad9 位址的 UDP／TCP 53
- 公開目的地的 TCP 443、TCP 853、UDP 443
- IPv6 僅 `2000::/3`，且須先通過特殊用途排除

私網 LAN、主機服務、metadata、NAT64 目的地在預設規則下不可達。nftables 只作用於該命名空間，**不是**主機防火牆，也不能取代邊緣 TLS、Access 或反向代理政策。

應用遭 RCE 時，攻擊者仍可讀寫同一個應用資料卷，且仍可對公開 443／853 外連。Guard 降低的是私網與主機／metadata 橫向移動，不是完整主機隔離。能控制 Docker daemon 的主機使用者位於 guard 之外。

## 8. 離線卷遷移

既有資料卷若不是 UID／GID 10001、目錄不是 `0700`、檔案不是 `0600`，應用 preflight 會拒絕啟動。遷移腳本**不會**自動停止容器，也**不會** `chmod 777`。

語法：

```sh
sudo scripts/security/migrate-volume-ownership.sh \
  --project dns-worker \
  --backup-dir /var/backups/dns-worker
```

可選：`--image IMAGE`、`--dry-run`。測試專用：`--inspect-tree DIR`。

執行前，管理員必須先停止**所有**掛載該 data 或 config 卷的容器，包含非本 Compose 專案的容器。腳本會檢查 `docker ps`，發現仍在執行就失敗。

真實執行順序：

1. 只接受 `${PROJECT}_dns_worker_data` 與 `${PROJECT}_dns_worker_config`
2. 拒絕 symlink、硬連結與特殊檔
3. 在任何 mutation 前，把兩個卷的**整棵樹**備份到新目錄；備份目錄 `0700`、檔案 `0600`；已存在的備份組拒絕覆寫
4. 以 SHA-256 比對備份與來源內容
5. 把 SQLite／WAL／SHM 複製到暫存後才跑 `PRAGMA integrity_check`，避免唯讀 WAL lock 改到線上庫
6. 有資料庫時要求強持久 `.jwt_secret`；不輪替、不重產
7. 只對 data 卷遞迴設定 UID／GID 10001、目錄 `0700`、檔案 `0600`，再以雜湊確認內容未變
8. config 卷的內容、擁有者與 mode 保持原樣

設定卷的內容與原權限不由資料遷移工具修改。正式升級前必須確認實際使用的 `.env`／KEK 設定可由 UID/GID 10001 唯讀存取，並核對簽章及 KEK 的來源；不可把無法讀取設定後的預設值當作成功移轉。隔離測試覆蓋 data 卷內的持久簽章密鑰，不能替代每種自訂設定佈局的驗收。

Helper 容器在遷移期間以 root 執行，但能力有限、`--network none`、唯讀根、`no-new-privileges`。映像只使用本機已存在的釘死 digest；遷移過程不 pull。

契約測試及 `.110` 上全新隔離 Docker 卷已實測：舊 root 擁有的資料先被拒絕，完整備份及 SQLite integrity_check 後遷移至 10001；DB、加密快照、設定及簽章密鑰的位元組保持一致。正式資料卷沒有讀取或遷移。

## 9. 效能與協定相容性

效能來源 commit `3d4b32822319f3c1915f828673ac82d57ba918d7` 的相容目標仍保留在目前程式與回歸中：

- 回應中各 RR 獨立老化 TTL，較長 RR 不會被壓成共同下限
- Session 授權每次請求重讀資料庫
- 公開 DoH 每次請求重查 bound Access Point
- 快取命中仍寫完整查詢日誌
- HTTP/2／HTTP/3 上游連線仍做連線期目的地位址檢查

`test_dns_cache_ttl`、`test_cache_publication`、`test_performance_security`、`test_ssrf_pool_guard`、`test_http2_pool_concurrency`、`test_fresh_authorization` 在本機回歸中通過。這是離線／合成測試證據，不是正式網路或裝置端到端量測。

反向代理必須把客戶端實際 HTTP 版本以 `X-Http-Version` 傳給後端；範例管理 listener 固定寫 `2`，公開 listener 使用 `$server_protocol`。`MIN_HTTP_VERSION` 預設仍是 `1.1`。若要強制 HTTP/2 或 HTTP/3，需另設該變數並在隔離環境驗證。

## 10. 建議的隔離驗收順序

在真實 Cloudflare Access 與正式主機切換之前：

1. 準備兩個不同 HTTPS origin、Access team hostname、64 hex AUD；若要建立首位管理員，再設 `CF_ACCESS_BOOTSTRAP_EMAIL`
2. 使用 `compose.local.yaml` 做隔離建置與啟動；確認 guard 健康、應用在 marker 缺失時拒絕啟動、healthcheck 為 404
3. 既有 root 擁有卷先做離線備份與遷移
4. 管理面未帶合法 Access JWT 時，SPA、assets、`/api`、WebSocket 皆不可用
5. 公開 DoH：未知／未綁定／撤銷／legacy／DB 失敗不得得到 DNS answer；合法 bound token 的 GET／POST 可解析
6. 出站：私網、主機、metadata、NAT64 不可達；公開 443／853 與 Quad9 bootstrap 可達
7. 確認沒有 `docker.sock`、privileged、host network
8. 多主機若要測，只允許預先指定的窄閘道來源

請以安全稽核報告所列的實際驗證 revision 與結果為準。

## 11. 驗證與發布條件

完整結果見 [PR2 安全稽核](security/PR2_AUDIT.md)，原始去識別化證據存於 `docs/security/results/`。可重複的工具位於 `scripts/security/`。

- 真實 Cloudflare Access／Tunnel／管理域名尚未建立，不能把測試簽章 fixture 當成租戶端到端驗收。
- 標準 Dockerfile 已在 GitHub Actions 成功建置；`.110` 使用獨立映像、網路與全新資料卷驗證，不使用正式資料。
- Trivy 映像仍有 Debian 未修補的 HIGH 漏洞時，保留失敗狀態及發布阻擋；不得設定全域 ignore 或 `continue-on-error`。
- Workers Edge 無法控制平台 fetch 的實際 DNS 連線目標；此文件的網路命名空間隔離承諾僅適用預設 Serverfull Docker 棧。
- RCE 後仍可存取應用自己的資料卷與允許的公網 HTTPS；這是縮小影響範圍的防護，不是 RCE 後資料安全保證。
- Guard 與應用需成對更新／重建。預設 Compose 的 `depends_on.restart` 會協調 Compose 發起的更新；重啟後必須等健康檢查通過才恢復入口流量。
