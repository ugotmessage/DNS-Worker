# Current deployment update (2026-12-18)

The integrated runtime is now deployed after exact-commit checks and actual target-host validation. Both rebuilt image scans passed; previous Debian blockers below are historical. See [current deployment and raw evidence](RELEASE_VALIDATION_20261218.md). Main remains unmerged.

# PR #2 安全強化與隔離驗證

隔離主機實測：2026-12-16；GitHub 乾淨環境複驗：2026-12-17。分支：`feat/hybrid-doh-hardening`。**保留 Draft，不合併 main、不更新正式服務。** 使用者確認尚未建立 Cloudflare Access，要求先完成隔離驗證；真實租戶與裝置端驗收因此另列。

## 已修正的問題

| 問題與證據 | 修正 | 回歸驗證 |
| --- | --- | --- |
| 只靠兩個 Host 與反代限制，不能證明請求已經通過 Access | 所有管理 SPA、assets、API、WS 在應用內驗證 RS256、固定 issuer/AUD、有效時間與固定 JWKS 來源；Access 後仍須原有 session/RBAC | 真實 RSA 簽章 fixture、偽造／錯誤／過期／故障／重新導向／過大 JWKS 拒絕 |
| 未配置雙網域仍可進入舊管理模式 | 啟動時必須有兩個不同 HTTPS origin 與有效 Access 設定；路由缺設定回 503 | hybrid routing / Access 測試 |
| 公開 DoH 容易因快取或資料庫錯誤延用舊授權 | 每次最小 SQL 查驗目前 bound AP；未知／未綁定／撤銷 404，資料庫失敗 503；不作匿名 fallback | `test_performance_security`、`test_fresh_authorization` |
| Turso 泛用 SELECT 快取及登入正授權快取可能延遲撤銷 | Turso 不快取 AP、session、user、敏感金鑰及 system_settings；登入每次讀 session JOIN user，並核對擁有者及目前角色 | 撤銷、角色降級、擁有者不符、DB 故障與 adapter 請求次數 |
| 空庫首位管理員與歷史 migration 預設開放註冊 | 首位管理員限定指定的已簽署 Access email；0085 關閉新庫及升級庫註冊；普通註冊 INSERT 原子檢查開關與配額 | passwordless / max-users / invite / Turnstile |
| URL 預先查 DNS 再交給 fetch 會有重解析窗口 | Node／Bun 外連改用 native HTTP(S) 與 connect-time DNS 驗證；驗證所有地址、原主機 TLS/SNI、手動 redirect、取消與大小限制 | Node、Bun SSRF/rebinding 私網 canary、TLS、重新連線、壓縮／大小／取消測試 |
| 持久 JWT 密鑰讀取失敗後重建會使既有密文失效；路徑檢查／讀取有競態 | 不接受弱密鑰、不靜默覆寫／輪替；O_NOFOLLOW 開檔後以同一描述符檢查／讀取；新檔 O_EXCL、0600、fsync | 持久化、弱／損毀／權限／symlink 拒絕；CodeQL 追蹤 |
| 非 root、唯讀與出站隔離原為選用 | 預設 Compose 強制 guard netns、UID 10001、RO root/config、caps 0、NNP；preflight 缺任一條件拒絕啟動；umask 077 | 容器契約與真實命名空間檢查 |
| 容器 RCE 可直接連 LAN／主機／metadata | 專用 nft 規則先拒絕私網、保留地址、metadata、NAT64／mapped／6to4；僅允許指定 DNS bootstrap 與公網 443／853 | 不經應用 URL validator 的原生 socket 測試，含活著的私網 canary 正控制 |
| 離線遷移只檢查 SQLite 檔頭及部分檔案 | 全卷備份、檔案雜湊、離線副本 PRAGMA integrity_check、拒絕連結／特殊檔、檢查所有使用卷的運行容器、遞迴 10001/0700/0600 | 真實新建 Docker 卷遷移及內容連續性 |
| 上游排程可直接寫 main 並觸發發佈 | 已停用遠端舊流程；分支改為僅開審查 PR、無 auto-merge、不執行上游程式；Action SHA 釘選、最小權限、Dependabot | GitHub workflow 狀態與 CI 證據 |

## 隔離環境與保護邊界

主機為 `.110`，所有測試使用新建 `dwpsec20261216` 專案、獨立 bridge、獨立映像與資料卷，入口只綁 `127.0.0.1:18080`。SQLite、Access 簽章、AP、session、密鑰與加密快照全部為新生成的合成資料；沒有讀取正式查詢紀錄或複製正式憑證。

標準 Dockerfile 已由 GitHub Actions 成功建置。`.110` 的舊 builder 不支援 `COPY --chmod`，已改為相容的 COPY + chmod；舊 builder 匯出 npm 層耗時，因此隔離 runtime 使用本機完整 build 的產物、相同 runtime stage 與已記錄雜湊。這不等同宣稱兩個建置的 image ID 相同。

Guard 是唯一有限 root 初始化例外：使用 NET_ADMIN 安裝**自己的網路命名空間**規則，再用 SETUID／SETGID／SETPCAP 降到 UID/GID 10001，清空五組 capability。沒有修改主機 firewall，沒有 privileged、host network 或 docker.sock。其 health helper 短暫以服務設定的 root 執行，只讀取固定狀態；長駐 PID 1 實測為 10001／cap 0／NNP。

`DS-0002` 只對這個無 listener 的初始化 guard 有逐檔、2027-01-31 到期例外；不豁免 CVE。續期必須重新檢查初始化降權證據。應用程式及其映像預設均為非 root。

## 實測結果

| 驗證 | 結果／範圍 |
| --- | --- |
| 本機完整前端與 Serverfull bundle build | 通過 |
| TypeScript noEmit | 通過 |
| Node 與 Bun 1.4.5 SSRF/rebinding 契約 | 通過；私網 canary 接到的連線為 0 |
| Access 密碼學、origin、偽造 header | 通過；測試簽章，不是真實 CF 租戶 |
| 持久密鑰與容器靜態契約 | 通過 |
| 效能相容、TTL、cache publication、H2 並行、GeoIP singleflight、測試工具 | 通過 |
| 註冊、配額、邀請碼、Turnstile、session/Turso 新鮮授權、遷移契約 | 通過 |
| 完整 Serverfull 整合 | 本機 Bun 1.4.5 及 Linux Node 22 CI 通過 UDP／DoT／HTTP／HTTPS／H2／DoH／Access／cookie；Mac Node 26 有既有 UDP reusePort ENOTSUP 限制 |
| 真實 guard 啟動 | healthy；PID 1 UID/GID 10001、CapInh/Prm/Eff/Bnd/Amb 全 0、NNP=1；marker root/0444 且 netns inode 相符 |
| 出站原生 TCP / DNS | 公網 HTTPS、bootstrap 可用；LAN、gateway 主機、活私網 canary、metadata、mapped/NAT64/ULA 探測失敗；IPv6 無路由的結果不冒充已送出封包的 filter counter 證明 |
| 真實 Docker 卷遷移 | 舊 root 卷先被 preflight 拒絕；全卷備份及 integrity_check 通過；遷移後同一 preflight 通過，DB／JWT／加密快照／config 位元組一致 |
| 應用端到端／撤銷／重啟／日誌 | 22 項 active HTTP 檢查通過；重建後原 session／簽章有效；熱快取撤銷／未綁定 AP 404、撤銷 session 401、DB 故障 503；4 次查詢全數落庫，遵循原有約 10 秒批次窗口 |
| 加密資料連續性 | 遷移及容器重建後，以原持久密鑰成功解密合成資料列；無金鑰輪替 |

缺少 guard、可寫 root filesystem、root 使用者的啟動嘗試均實際退出 1，見 [負向啟動測試](results/negative-preflights.json)。隔離容器、網路、資料卷及合成憑證已清理；正式映像、啟動時間與 restart count 保持一致，見 [清理與正式服務核對](results/cleanup.json)。

## GitHub 乾淨環境複驗

程式／測試 revision：`687186707e85e5dcfd3ac60f10ee9f99b74a4098`。

| 檢查 | 實際結果 |
| --- | --- |
| [Node 22 與完整隔離 Docker 驗證](https://github.com/ugotmessage/DNS-Worker/actions/runs/49942439977) | 全部通過；標準 Dockerfile 與 guard 都由乾淨 runner 建置，16 個隔離階段及清理通過 |
| [CodeQL](https://github.com/ugotmessage/DNS-Worker/actions/runs/49942439891) | 分析及 CodeQL 安全總結成功，沒有新增告警 |
| [Trivy](https://github.com/ugotmessage/DNS-Worker/actions/runs/49942439917) | filesystem／secret／config 通過；應用與 guard 映像各 48 筆 HIGH、0 CRITICAL，均保持失敗 |
| 發布閘門 | 使用上述真實 check-runs 重放 evaluator，`ok=false`、`fatal=true`，確實拒絕有漏洞的映像；10 個 mock 邊界案例亦通過 |

原始 [CI 矩陣](results/ci-2026-12-17.json)、[隔離摘要與階段結果](results/ci-6871867/summary.json)、[去識別化 driver log](results/ci-6871867/driver.log)、[實際發布阻擋判定](results/release-gate-real-evaluation.json) 已版本化保存，避免只依賴短期 Actions artifact。CI 工具遇到的環境依賴、隱藏檔名前綴及 readonly WAL 驗證問題已修正；完整重跑成功。

## 自動掃描及發布阻擋

初次提交 `172f47b` 的 CodeQL 發現密鑰路徑競態、測試 fixture 路徑競態與研究控制端錯誤資訊外洩，已逐項修正。第二次 `d9b9cdb` 的分析 job 成功，但 CodeQL 安全總結仍有兩項告警，不能把 job 成功當成安全掃描無告警；第三次 `6eeeff4` 的 CodeQL 安全總結及分析 job 均成功，沒有新增告警。

Trivy 同時建置並掃描應用與 guard 映像，兩項 job 都是強制發布條件；guard 也會先套用可取得的 Debian 更新。

第二次與最終 GitHub Trivy filesystem／secret／config **通過**。映像 `d9b9cdb` 掃描為 **48 個 HIGH 套件告警、0 CRITICAL，仍失敗**，見 [原始掃描表](results/trivy-image-d9b9cdb.txt)。多個告警對應同一 CVE 的不同 Debian 套件，不能把數量視為 48 個獨立 CVE。已透過 apt upgrade 更新有修補版本的套件；其餘沒有 Debian 修補版本的項目保持可見，沒有全域 ignore／ignore-unfixed／continue-on-error。

最終 guard 掃描同樣為 48 筆 HIGH、0 CRITICAL，見 [guard 原始掃描](results/trivy-guard-6871867.txt)。兩個映像的許多告警來自相同 Debian CVE，不可加總當作獨立漏洞。這些映像不得作為已通過漏洞驗收的正式發布。套件目前不可達或缺乏必要權限的分析，只能作為影響評估，不能代替有證據的修補或經審查的有限期 VEX。

舊上游同步 workflow `454487747` 於 `2026-12-16T02:08:59Z` 已確認 `disabled_manually`。main 內容沒有變更；新版 review-only workflow 需在驗收合併後才可重新啟用。[上游審查與發布規則](../UPSTREAM_SECURITY_REVIEW.md) 說明其餘必要設定。

## 效能分支相容性

納入 `research/dns-performance` 的已驗證來源 `3d4b32822319f3c1915f828673ac82d57ba918d7` 所需程式與可重複工具，保留：逐次最小 AP SQL、快取命中完整查詢日誌、每個 RR 與 negative SOA TTL 正確老化、不提供 stale answer、profile/策略隔離、HTTP/2／HTTP/3 connect-time 守衛與連線重用。沒有以授權快取、停用 SSRF 或關閉日誌換取速度。

## 尚待驗收與殘餘風險

1. 真實管理域名、Cloudflare Access 政策／Team／AUD、Tunnel，以及 Apple 實機重新安裝描述檔尚未驗收。測試 JWKS preload 只存在隔離 override，正式映像不載入它。
2. 未修補的 Debian HIGH 告警仍阻擋映像發布；需追蹤更新或完成逐 CVE 的受影響性分析，不能宣告零漏洞。
3. RCE 仍可讀寫應用自己的資料與向允許的公網 HTTPS 外傳。隔離降低橫向移動風險，不保證 RCE 後資料安全；主機、Docker daemon 與可修改 Compose 的操作者均為信任邊界。
4. Workers Edge 的平台 fetch 無法釘住實際 DNS 連線目標；Serverfull 的 connect-time 防護與 namespace firewall 不能延伸宣稱到 Edge。
5. WEB1／WEB2 多主機代理、限流、TLS/SNI、真正 cloudflared 與 Access 政策尚未切換。禁止直接套用同主機 loopback 範例；需按部署文件設定精確的橋接來源。
6. 儲存庫 branch protection、required checks、release environment reviewers 等設定須另行核對。檔案提交本身不代表這些 GitHub 設定已啟用。

所有正式切換前都需先關閉入口、備份與核對簽章／KEK 連續性，再逐步開放；不得為了啟動成功改為 root、放寬內網或重建既有密鑰。
