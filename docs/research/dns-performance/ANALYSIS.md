# 瓶頸分析與安全設計

## 已確認

1. **每次轉發前的重複 DNS 預解析是單查詢的主要可移除開銷。** Bun 診斷的安全檢查 P50 8.42 ms；完整原始冷快取 C1 的 `upstream_prepare` 各 trial 均值約 5.49–7.68 ms，而已建立的 H2/H3 連線仍逐次做預解析。這部分不在 `transport.latency`，但在 pipeline 的 prepare 時間與用戶端總延遲內。不是把計時改小就算變快。
2. **HTTP/2 冷突發缺少建連中的 Promise 共用。** 實際 C64 造成 64 個 session；獨立離線測試同樣重現。H3 原來已有 pending-connect 共用。只拿掉每次預解析，會讓 Node 的 H2 連線風暴更容易觸發，故不能單獨採用。
3. **快取 publication 綁在 GeoIP 完成後，而且使用可能已清零的 query bytes 計算變體。** 受控測試阻擋 GeoIP 時，修正後可以先發佈快取，完整日誌仍在 GeoIP 完成後落盤。修改前有冷查詢重複外送的風險；正式流量發生頻率未做侵入式量測。
4. **快取命中漏記日誌與 wire TTL 不遞減是已實測的既有缺陷。** 原始完整基準的熱快取 900/900 命中，0/900 日誌；修正後要求每次命中仍記錄、讀目前設定、維持 E2EE／零保留限制。TTL0 不快取；負回應依 SOA TTL/MINIMUM，不再預設 60 秒；保留各 RR 的 TTL 差異及 OPT flags。
5. **同 IP 的 GeoIP 並行放大。** 受控 100 個同時 enrichment 原來發出 100 次 provider fetch，現在 1 次；所有呼叫都收到 metadata。沒有負快取，也沒有關掉 enrichment／query logs。

6. **CPU profiling 發現公開 DoH 的通用 AP 查詢仍有可移除成本。** 在已完成 transport/cache 修正的 Bun child CPU profile 中，2581 個 samples 有 492 個（19.06%）落在 `SQLite.get → first → findByKey`，是最大的單一 self-sample 節點。原通用 SQL 使用 UNION、Profile Key fallback 與排序，公開 DoH 最後卻只接受 bound AP。新增專用 `findBoundAccessPointByToken`，以唯一 token 索引、INNER JOIN 當下存在的 profile，只讀 identity 欄位。它依然每次查 DB，撤銷／解除綁定／重新綁定／DB 故障都立即生效；一般管理／legacy 的 `findByKey` 不變。SQL micro A/B 與同功能 sustained A/B 另保存原始結果。

CPU profile 另有 HTTP/2 flush、Request/Response 建立等成本。這是完整 child 生命週期取樣（含啟動與排空），不是純查詢 CPU 占比，也不能將 19% 直接換算成 19% 用戶端加速。原始 profile 的 lab 路徑已改成 `repo:///`，query 值不在 CPU profile 內；見 `cpu-profile-summary.json` 與 `worker-pre-auth.cpuprofile`。

## 沒有證據支持立即修改的部分

- SQLite 原來已有 256 筆 statement cache、WAL 與批次日誌寫入，這些機制保留。原始 C1 冷查詢 100 次的同步 DB 呼叫總計約 34–38 ms，不足以解釋每次約 17 ms 的總延遲，故先修重複 DNS；之後的 CPU profiling 才支持針對公開 AP 的通用 SQL 做精簡。沒有把逐次驗證換成 credential cache。
- AP token 與 profile key 已有唯一索引。不同使用者與 AP 的授權不以記憶體快取替代。
- 正式環境只讀聚合顯示本地 rules/lists/profile Bloom/global compiled rules 皆為 0；本次不把實際沒有的巨量本地規則推定為瓶頸。合成 BLOCK 路徑另有完整測試；大型規則集尚非這次實際部署的主要情境。
- 正式容器原本無 Docker CPU/RAM quota，讀到的 throttled 次數為 0，沒有把正式服務降速歸咎於 Docker 限制。實驗的 1 CPU/512 MiB 是刻意固定比較條件。
- Host systemd-resolved 使用外部 bootstrap，容器 DNS 經 Docker stub 到 host，沒有觀察到依賴自己 DoH 的循環。這是設定檢查，不能排除未來網路／路由變更。
- 20,000/300 秒不是當下已證實的瓶頸，維持原上限。擴大 TTL、stale serving、跨 profile 共用答案都未採用。

## 安全驗證整合

每次轉發仍用 `isSafeUrl` 拒絕私人 literal IP、內部名字、metadata、帶憑證 URL 及不允許的 schemes。只有 Serverfull 原生 HTTP pool 的重複預解析被移除：

- H2 新建連線仍使用 `safeNodeDnsLookup`，檢查解析結果中的**全部** A/AAAA，callback 僅交回已驗證的結果。Node 的受控 DNS stub 與 Bun 的實際私網 canary 測試均確認拒絕私網連線。
- H3 在建立 session 時使用同一安全解析，之後傳入已驗證的 literal address，保留原 hostname SNI／憑證驗證與 PQC 策略。
- 重用既有 TCP／QUIC 連線不會因 DNS 改變而把其 peer 換成私網；斷線後建立新連線必須重新驗證。不做有過期窗口的正向 IP 驗證快取。
- Edge fetch 與其他 socket transports 保留既有預解析；HTTP redirect 不自動跟隨。HTTP/1.1、明文 strict-PQC 降級策略不變。
- H2 pending-connect 共用以 origin + strict-PQC 分開；舊 session 的 close/error 不會刪除新的 replacement；shutdown generation 阻止建連途中重新塞回 pool。
- 回答快取新增完整 query semantics（排除 transaction ID）到 salted digest，包括 CD、DO、EDNS options、QCLASS；保留 profile 與 client ECS bucket 隔離。清設定時也使尚未完成的快取 publication 失效。

## 設計參考

採用成熟 resolver 常見的「連線時 bootstrap／固定目標，連線存活期間重用」原則，不複製第三方程式碼。AdGuard dnsproxy 的 DoH transport 用 bootstrap dialer 及長存 transport；本專案同樣把安全檢查放到實際建連，不靠逐次無關的預解析。參見 [AdGuard DoH source](https://github.com/AdguardTeam/dnsproxy/blob/master/upstream/doh.go)、[Node HTTP/2 sessions](https://nodejs.org/api/http2.html)。

SSRF 的 DNS rebinding／目標 IP 驗證參考 [OWASP SSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)。TTL 不延長與負快取遵循 [RFC 2181 §8](https://www.rfc-editor.org/rfc/rfc2181#section-8)、[RFC 2308 §5](https://www.rfc-editor.org/rfc/rfc2308#section-5)。沒有因為其他專案可設定最小 TTL，就在這裡放寬正確性。

## CPU 資源與持續負載

相同修正後版本、C64、每 trial 1000 次、3 trials、日誌完整：將實驗容器由 1 CPU 改成 2 CPU，熱快取總 QPS 約 445→863，BLOCK 約 485→938，RSS 峰值低於 107 MiB，12000/12000 查詢日誌落盤。這是 **CPU quota 比較，並非兩個 Worker**；benchmark client 與 server 共用 quota。Bun process CPU 可以超過 100%，因此不需假設只能用單核心。

獨立 CPU-profile 診斷在 1 CPU 限制下，熱快取窗 32 個 CFS periods 中 31 次 throttling，BLOCK 28 個中 27 次。這支持「持續負載下實驗 CPU cap 限制吞吐」；正式服務原本沒有該 cap，因此不能說正式服務也被 Docker throttling。多核心 Node cluster 會改變 runtime、HTTP/3 能力、快取命中與 SQLite 競爭，這次不以未測試的 workers 設定當成已完成最佳化。

SQL micro A/B（平均每次呼叫）：Node 約 40.35→10.54 µs；Bun 約 119.27→35.45 µs。這是合成 fixture 的 DB 局部成本，不當成整個 DNS 請求的延遲。相同功能的 CPU2/C64 持續測試，熱快取 855→983 QPS（+15.0%），BLOCK 944→1092 QPS（+15.7%），兩邊各 6000 次全數記錄、零錯誤。
