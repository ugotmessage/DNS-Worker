# 上游與發佈安全審查

本文件說明 DNS-Worker 在追蹤 `Oppidi/DNS-Worker` 時的審查清單、GitHub Actions 安全預設、實際已跑過的掃描結果，以及**無法**靠提交 workflow 強制執行的儲存庫設定。提交這些檔案不會自動改寫 GitHub 的 branch protection、environment protection 或預設 token 權限。

工作樹：`feat/hybrid-doh-hardening`。本地 HEAD 在撰寫時為 `6eeeff4dd21198fffbf31b701f2e1ffb00bc4d37`。草稿 PR2 仍為 draft：<https://github.com/ugotmessage/DNS-Worker/pull/2>。遠端 `main` 仍為 `a3e06489b017d79a73d2e77266ef0693c41b6756`，本次沒有合併、沒有改 `main`。

## 1. 原有風險與目前遠端狀態

先前 `.github/workflows/sync-upstream.yml` 具備：

- `permissions.contents: write`
- 每 6 小時排程與 `workflow_dispatch`
- 使用未釘選的 `actions/checkout@v7` 與第三方 `aormsby/Fork-Sync-With-Upstream-action@v3.4.3`
- 將上游 `main` **直接寫入**本倉庫 `main`

這會讓未審查的上游 commit、workflow、Dockerfile、依賴與遷移，在維護者閱讀 diff 之前進入預設發佈路徑。`publish-alpha` / `publish-docker-alpha` 會在 `main` push 後發佈 alpha；若 auto-sync 寫入 `main`，發佈就可能跟著未審查內容一起跑。

工作樹裡的新流程改為**只開審查用 PR**，分支名稱形如 `sync/upstream-<12 hex>`。它：

- 不 push `main` / 預設分支
- 不開啟 auto-merge
- 合併時停用 git hooks（`core.hooksPath=/dev/null`）
- 不執行 `npm`、`bun`、Docker build 或倉庫內腳本
- PR 標題與 body 只使用 hex SHA，不把上游 commit message 插進 shell
- 若 merge 衝突則失敗且不推送

遠端已核對的狀態（2026-12-16，唯讀 GitHub API）：

- 舊直寫 workflow **id `454487747`**，路徑 `.github/workflows/sync-upstream.yml`，名稱 `Upstream Sync`，狀態為 **`disabled_manually`**
- API `updated_at` 為 `2026-12-16T10:08:59+08:00`，對應 `2026-12-16T02:08:59Z`
- 停用後 `main` 仍為 `a3e06489b017d79a73d2e77266ef0693c41b6756`
- 新的 review-only workflow 與舊 workflow **共用同一路徑**。在該檔合併進預設分支、且維護者核准之前，這個 workflow **必須維持 disabled**。合併後才由 operator 手動 enable。不要在草稿 PR 階段重新啟用。

本地改檔不會改變遠端 workflow 的 enabled/disabled 狀態。

## 2. 已加入的 GitHub 安全 CI 預設

| 項目 | 檔案 | 觸發 | Token 權限 |
| --- | --- | --- | --- |
| CodeQL JavaScript/TypeScript | `.github/workflows/codeql.yml` | `main`/`dev` push、對這些分支的 PR、每週排程、手動 | job：`contents: read`、`security-events: write`、`actions: read` |
| Trivy 檔案系統 / secret / config | `.github/workflows/trivy.yml` job `filesystem` | 同上 | `contents: read`、`security-events: write` |
| Trivy 建置後映像掃描 | `.github/workflows/trivy.yml` job `image` | 同上 | 同上 |
| Dependabot | `.github/dependabot.yml` | GitHub Dependabot 服務 | 由 Dependabot 開 PR，不在此授予 write 給 PR workflow |
| 上游審查同步 | `.github/workflows/sync-upstream.yml` | 每 6 小時、手動 | workflow 預設唯讀；僅該 job 有 `contents: write` 與 `pull-requests: write` |
| 發佈安全閘門 | `.github/actions/release-security-gate/` | 由 publish / docs job 在 checkout 後呼叫 | 使用 `github.token`；job 僅加 `checks: read`、`actions: read`、`contents: read` |

安全邊界：

- 使用 `pull_request`，**不使用** `pull_request_target`
- PR 上的掃描 job 沒有 write token，除了上傳 SARIF 所需的 `security-events: write`
- 來自 fork 的 PR 在 token 為唯讀時，略過 SARIF 上傳，避免失敗掩蓋掃描本身
- 所有第三方 / 官方 Action 都釘選完整 commit SHA（見第 6 節）
- Trivy 二進位從 Aqua 官方 GitHub Release `v0.77.0` 下載，並核對 SHA-256
- 映像掃描先 `docker build`，再 `docker save` 成 tarball，然後 `trivy image --input`。掃描步驟不設定、不掛載 `docker.sock`
- 映像掃描 job **不**登入 registry、**不** push
- CodeQL 使用 `javascript-typescript` 與 `build-mode: none`，分析階段不跑 `npm install` 或應用腳本

### 2.1 實際 GitHub Actions 結果

這些掃描**已經**在草稿 PR2 上跑過。CodeQL workflow 的 conclusion 不能當成 alerts 已清空，因為 Analyze job 可以在仍有 alerts 時顯示 success。要以 check run 名稱 `CodeQL`、app `github-advanced-security` 的結論為準。

| 輪次 | Commit | CodeQL run | Trivy run | 已核對結果 |
| --- | --- | --- | --- | --- |
| 第一次 | `172f47ba0614746832f72f02dccf73aaabe80deb` | [49697591336](https://github.com/ugotmessage/DNS-Worker/actions/runs/49697591336) | [49697591385](https://github.com/ugotmessage/DNS-Worker/actions/runs/49697591385) | CodeQL workflow conclusion `success`，但 check `CodeQL` 為 `failure`：5 個新 alerts（4 high、1 medium）。Analyze job `Analyze JavaScript/TypeScript (javascript-typescript, none)` 為 `success`。Trivy filesystem 與 image job 皆 `failure`。 |
| 第二次 | `d9b9cdbfa72f378846032f0ca51ef5d96a39afab` | [49699322984](https://github.com/ugotmessage/DNS-Worker/actions/runs/49699322984) | [49699323122](https://github.com/ugotmessage/DNS-Worker/actions/runs/49699323122) | Analyze job 再次 `success`，check `CodeQL` 仍 `failure`：2 個 high alerts。Trivy filesystem / secret / config job **PASS**。Image job **FAIL**：Debian 13.8，`Total: 48 (HIGH: 48, CRITICAL: 0)`。Fixed Version 欄空白。GHAS check 名稱 `Trivy` 在此輪為 `success`，與 image job 失敗並存，**不能**拿來當映像閘門。 |
| 第三次（根因修補後重跑） | `6eeeff4dd21198fffbf31b701f2e1ffb00bc4d37` | [49700492967](https://github.com/ugotmessage/DNS-Worker/actions/runs/49700492967) | [49700493023](https://github.com/ugotmessage/DNS-Worker/actions/runs/49700493023) | check `CodeQL` 為 `success`，摘要「No new alerts in code changed by this pull request」，annotations 0。Filesystem job **PASS**。Image job 仍 **FAIL**：同樣 `Total: 48 (HIGH: 48, CRITICAL: 0)`，OS `debian 13.8`。GHAS `Trivy` check 再次為 `success`，仍不可代替 image job。 |

第二次 CodeQL 的 2 個 high 對應 `src/serverfull/jwtSecret.ts` 的 insecure temporary file，以及 `test/test_persistent_jwt_security.ts` 的 filesystem race。後續 commit 已改為 descriptor / `0600` 與 fd 讀取路徑；第三次 CodeQL check 已轉為 success。映像掃描沒有做全面 ignore。`apt-get upgrade` 之後仍留下 Debian 13 尚未提供修復版本的 HIGH。

第一次與第二次的 run id 以本節表格為準。不可再寫「尚未在 GitHub Actions 上跑過」或「本機沒有任何 CI 結果」。

## 3. 上游變更審查清單

每次合併 `sync/upstream-*` PR 或手動同步前，維護者應逐項勾選。任一項無法確認即不得合併、不得發佈。

### 3.1 差異範圍

- [ ] 確認 PR head 為 `sync/upstream-<sha>`，且沒有被 force-push 成其他來源
- [ ] 檢查 `git log --oneline <base>..HEAD` 與 `git diff <base>...HEAD` 的完整檔案清單
- [ ] 標出本倉庫相對上游的本地安全修補（例如公開 DoH 必須查 DB、bound AP、header/部署限制），確認沒有被上游覆蓋
- [ ] 檢查是否新增或修改 `.github/workflows/**`、`.github/dependabot.yml`、composite action
- [ ] 檢查是否新增可執行腳本、`package.json` scripts、Dockerfile `RUN`、compose command

### 3.2 依賴

- [ ] 根目錄 `package.json` / `package-lock.json`
- [ ] `web/package.json` / `web/package-lock.json`
- [ ] `docs/package.json` / `docs/package-lock.json`
- [ ] 檢查新增 `overrides`、git 依賴、非 registry 來源、install script
- [ ] 對照 Dependabot / Trivy filesystem 的 HIGH/CRITICAL 與 secret 結果
- [ ] 確認 lockfile 與 manifest 一致；發佈 workflow 已改為 `npm ci`，lockfile 漂移會讓發佈失敗

### 3.3 基礎映像與容器

- [ ] `Dockerfile` 的 `FROM`（目前為 digest-pinned `node:22-bookworm-slim` 與 `oven/bun:1.4.5-alpine`）是否改 digest / 標籤 / 發行版
- [ ] 是否改為以 root 執行、擴大 `apt` 套件、改 healthcheck 或暴露埠
- [ ] Trivy 映像掃描是否出現新的 HIGH/CRITICAL OS 或函式庫漏洞
- [ ] compose / deploy 檔是否把管理介面、DNS、資料庫埠改成對公網開放

### 3.4 Workflow 與權限

- [ ] 沒有新增 `pull_request_target` 並 checkout / 執行 PR 內容
- [ ] 沒有在可被 PR 觸發的 workflow 授予 `contents: write`、`packages: write`、`id-token: write` 以外的不必要權限
- [ ] 發佈與 Pages 部署仍限制在 tag / `main` / `dev`，且拒絕 `sync/*`
- [ ] 發佈與 Pages job 在 checkout 之後、任何 publish credential / `npm publish` / Docker login / Pages deploy 之前呼叫 `release-security-gate`
- [ ] Action 參考仍為完整 SHA，而不是可移動 tag
- [ ] 沒有把 `secrets.*` 傳給不受信任的步驟、gate 或 Docker build-arg

### 3.5 威脅與權限模型

- [ ] 公開 DoH / 管理 API / 註冊 / MFA / session 的授權是否放寬
- [ ] 未知或未綁定 Access Point 是否重新 fail-open
- [ ] CORS、cookie、CSRF、Host / forwarded header 信任是否擴大
- [ ] 日誌是否開始記錄完整 DoH URL、token 或查詢內容
- [ ] SSRF / 上游 URL 驗證、私網拒絕、TLS 驗證是否被拿掉
- [ ] 預設帳密、bootstrap、invite、admin 角色判斷是否改變

### 3.6 資料庫遷移

- [ ] `migrations/*.sql` 是否新增、重排或改寫既有編號
- [ ] 是否有破壞性 `DROP` / `DELETE` / 欄位型別變更
- [ ] Serverfull SQLite 與 Workers/D1 路徑是否都涵蓋
- [ ] 升級是否需要先做離線備份與可回滾演練
- [ ] 嵌入式 migration 產生腳本是否改變執行時機（例如 install/build 時跑）

### 3.7 效能與相容性

- [ ] DNS 熱路徑是否新增每次請求的遠端呼叫、鎖或未限制快取
- [ ] 公開 DoH 的「每次查 DB 驗證 bound AP」是否被改成憑證快取
- [ ] HTTP/2 / HTTP/3、DoT、ECS、DNSSEC 相關路徑是否改變
- [ ] Bun / Node 執行期、`engines`、映像基底是否改變導致行為差異
- [ ] 既有裝置描述檔、legacy token、本機反向代理假設是否仍成立

### 3.8 合併與發佈決定

- [ ] CodeQL check `CodeQL`（app `github-advanced-security`）、Analyze job、Trivy filesystem、Trivy image 在該 PR 上已成功，或已記錄可接受的例外
- [ ] 至少一位維護者完成上述清單
- [ ] 合併目標是受保護分支，且不是由 sync workflow 直接寫入
- [ ] 合併後才允許 tag / alpha / 文件部署進入發佈閘門

## 4. 發佈閘門

只在 workflow 寫 `environment: release` **不會**在安全檢查失敗時擋住發佈。2026-12-16 唯讀查詢顯示此倉庫 **沒有任何 GitHub Environment**（`total_count: 0`），因此也沒有已設定的 environment reviewers。`main` branch protection API 回 `Branch not protected`，ruleset 清單為空。這些設定**尚未**被驗證為已強制執行，本文件不宣稱它們已生效。

Workflow 內已做的限制：

- 穩定版 npm / Docker：只接受 `v*` tag push；`workflow_dispatch` 只接受預設分支或 `v*` tag
- Alpha npm / Docker：只接受 `refs/heads/main`
- Canary npm / Docker：只接受 `refs/heads/dev`
- 文件 Pages：只接受 `main` 或 `dev`
- 上述發佈 / 部署 job 若 ref 為 `sync/*`、`upstream-sync*`、`upstream/*` 會失敗
- 每個 publish job 與 docs 的 `build`、`deploy` job 都在 checkout 之後呼叫 `.github/actions/release-security-gate`
- gate 只拿 `github.token`，不把 `NPM_TOKEN`、Docker Hub token 或其他發佈密鑰傳進去
- 發佈 job 權限為 `contents: read`、`checks: read`、`actions: read`；沒有 `checks: write`
- Pages `deploy` job 另需 `pages: write` 與 `id-token: write`，並在 `actions/deploy-pages` 之前再次跑 gate
- 沒有 `continue-on-error`，也沒有自動 bypass

gate 行為：

- 驗證 `GITHUB_SHA` 為剛好 40 個 hex 字元，且 checkout 後的 `HEAD` 必須等於該 SHA
- 拒絕未知 branch、sync ref；`v*` tag 必須是預設分支或 `dev` 的祖先（GitHub compare `identical` 或 `behind`）
- 以 `gh api --paginate --slurp` 讀取 **該 SHA** 的 check runs，`per_page=100`，`filter=all`，合併所有頁
- 最長等待 20 分鐘，每 15 秒重試
- 必須同時成功：
  - check 名稱 `CodeQL`，app slug `github-advanced-security`
  - job 名稱 `Analyze JavaScript/TypeScript (javascript-typescript, none)`，app slug `github-actions`（這是 GitHub 對目前 matrix job 的實際 check run 名稱）
  - job 名稱 `Filesystem, secret, and config scan`，app slug `github-actions`
  - job 名稱 `Built image scan without docker.sock`，app slug `github-actions`
- 只比對上述常數名稱與 app slug。名稱相同但 app 被偽造的 check 不算數
- 缺少、仍在跑、逾時、failure、cancelled、skipped 或其他非 success 結論一律失敗
- gate 自己的 step / 發佈 job 名稱不會被當成必要檢查
- `main` / `dev` push 時，CodeQL 與 Trivy 可與 publish 並行；gate 會等到那些 check 結束或逾時
- tag 不會觸發 CodeQL / Trivy workflow；tag commit 必須已經有同一 SHA 在 `main` 或 `dev` 上留下的成功 check
- 目前 image scan 仍失敗，因此即使把本 gate 推上遠端，發佈也應被擋住，直到映像 HIGH 被真正修掉或維護者另作明確、可審查的例外。本變更沒有加入 blanket ignore。

建議的發佈順序：

1. 上游或功能變更以 PR 進入，不直推受保護分支
2. 完成第 3 節清單
3. 必要檢查通過：CodeQL 摘要 check、Analyze job、Trivy filesystem、Trivy image，以及既有測試
4. 人工核准後合併
5. 僅在合併後的 `main` 發佈 alpha；僅在 `dev` 發佈 canary；僅在審核後的 `v*` tag 發佈穩定版
6. 正式環境映像升級與資料庫備份在 GitHub 發佈之外另行授權，不由這些 workflow 自動部署到正式主機

## 5. 儲存庫設定（維護者必須手動完成）

以下項目無法靠提交檔案強制生效。2026-12-16 的唯讀查詢只確認了 workflow disable 狀態、Environment 清單為空、`main` 未受保護；**不要**把「文件寫了建議」當成「設定已完成」。

1. **預設分支**：確認 default branch 是預期的 `main`。排程 workflow 只在預設分支上的檔案版本執行。
2. **啟用 Actions**：若這是 fork，GitHub 可能停用來自上游的 workflow；需在 Actions 設定中明確啟用本倉庫的 workflow。
3. **Workflow 預設權限**：Settings → Actions → General → Workflow permissions 設為 **Read repository contents and packages permissions**。不要允許 Actions 建立或核准 PR 以外的額外寫入，除非另有審查。本倉庫的 sync job 需要能開 PR；若關閉「Allow GitHub Actions to create and approve pull requests」，審查 PR 會建立失敗。
4. **禁止不安全的 PR 觸發組合**：不要新增會在 `pull_request_target` 或 `workflow_run` 中 checkout PR head 的 workflow。
5. **Branch protection / ruleset（`main`，以及若使用則 `dev`）**：
   - Require a pull request before merging
   - Require approvals（建議至少 1）
   - Dismiss stale reviews
   - Require conversation resolution
   - Require status checks：`CodeQL`、`Analyze JavaScript/TypeScript (javascript-typescript, none)`、`Filesystem, secret, and config scan`、`Built image scan without docker.sock`，以及專案既有測試 job（若已存在）
   - Require branches to be up to date before merging
   - Do not allow bypassing the above settings（對管理員亦建議關閉或嚴格限制）
   - Block force pushes
   - Restrict deletions
   - 不要啟用對 `main` 的 auto-merge 規則給 sync bot
6. **Tag protection**：保護 `v*`，僅允許維護者建立發佈 tag。
7. **Environment `release`**：先建立 environment，再加入 required reviewers；限制可部署的 branch / tag。目前倉庫沒有任何 environment。即使建立了 `release`，若沒有 reviewers，workflow 裡的 `environment: release` 仍不會自動擋住發佈。真正擋住發佈的是 job 內的 security gate，外加之後才設定的 environment / branch protection。
8. **Environment `github-pages`**：限制部署來源為 `main` / `dev`。
9. **Secret 範圍**：`NPM_TOKEN`、`DOCKERHUB_TOKEN` / `DOCKER_TOKEN`、`DOCKERHUB_USERNAME` 只放在 `release` environment，不要放成可被任意 workflow 讀取的寬鬆 repo secret（若目前是 repo secret，至少用 environment 保護發佈 job）。
10. **Code scanning**：在 Settings → Code security 啟用 code scanning。公開倉庫已能跑 CodeQL；SARIF 上傳與 branch protection 所需的 check 名稱仍須維護者核對。
11. **Dependabot**：啟用 Dependabot alerts 與 Dependabot security updates。`dependabot.yml` 只描述 version updates。
12. **Secret scanning / push protection**：在儲存庫安全設定中啟用。Trivy secret scan 不能取代 GitHub secret scanning。
13. **舊 sync 排程**：workflow id `454487747` 已是 `disabled_manually`。在 review-only 檔案合併進預設分支並經核准之前，保持 disabled。合併後由 operator enable，並確認它只開 PR、不寫 `main`。

## 6. Action 與工具釘選（2026-12-16 以 `git ls-remote` 核對）

GitHub Actions 的 `uses: owner/repo@<sha>` 使用 **commit SHA**。若 tag 是 annotated tag，必須使用 peeled commit（`refs/tags/<tag>^{}`），不可使用 tag object SHA。

| 用途 | 來源 | Tag | 釘選 SHA | 核對方式 |
| --- | --- | --- | --- | --- |
| checkout | `actions/checkout` | `v7.0.1` | `3d3c42e5aac5ba805825da76410c181273ba90b1` | `git ls-remote https://github.com/actions/checkout.git refs/tags/v7.0.1`（lightweight，無 `^{}`） |
| setup-node | `actions/setup-node` | `v7.2.0` | `8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce` | `git ls-remote https://github.com/actions/setup-node.git refs/tags/v7.2.0`（lightweight） |
| CodeQL init / analyze / upload-sarif | `github/codeql-action` | `v4.39.7` | `536ab0cf61cdc964bbc218ac93b5274e7c297b2c` | tag object `faf3e3d1797bc5b1e86869552ce4a683cbc8d678`；peeled `refs/tags/v4.39.7^{}` |
| setup-qemu | `docker/setup-qemu-action` | `v4.4.0` | `99012661954931238ded8c8b007157a8430204e1` | lightweight |
| setup-buildx | `docker/setup-buildx-action` | `v3.12.0` | `8d2750c68a42422c14e847fe6c8ac0403b4cbd6f` | 維持既有 v3 主版本，lightweight |
| docker login | `docker/login-action` | `v4.8.0` | `8aa5831fb8d48d8f76594c7ddde61ae58019f550` | lightweight |
| build-push | `docker/build-push-action` | `v7.4.0` | `c3c9e263c25d99ce0380d002d59b67737d91b0dc` | lightweight |
| upload-pages-artifact | `actions/upload-pages-artifact` | `v5.0.0` | `fc324d3547104276b827a68afc52ff2a11cc49c9` | lightweight |
| deploy-pages | `actions/deploy-pages` | `v4.0.5` | `d6db90164ac5ed86f2b6aed7e0febac5b3c0c03e` | 維持既有 v4 主版本，lightweight |
| Trivy CLI | `aquasecurity/trivy` release | `v0.77.0` | tag commit `4443afacf0ed5869ea54462418ba06d9aaecdc0d` | 二進位不走 Action SHA，改核對 release checksum |
| Trivy Linux-64bit tarball | release asset | `trivy_0.77.0_Linux-64bit.tar.gz` | `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6` | 官方 `trivy_0.77.0_checksums.txt` |
| Trivy Linux-ARM64 tarball | release asset | `trivy_0.77.0_Linux-ARM64.tar.gz` | `fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595` | 官方 `trivy_0.77.0_checksums.txt` |
| 本倉庫 composite | `.github/actions/install-trivy`、`.github/actions/release-security-gate` | 工作樹路徑 | 本倉庫相對路徑，不使用浮動 tag | 發佈 job 以 `./.github/actions/release-security-gate` 呼叫 |

未再使用：`aormsby/Fork-Sync-With-Upstream-action`。

Dependabot 之後若更新 Action SHA，仍須重新 `git ls-remote` 核對，不可只接受浮動 tag。

## 7. 本機已做與尚未做的驗證

本節依實際指令結果勾選。未跑過的項目保持未完成。

本機已完成（2026-12-16，本安全工作樹，未 commit / 未 push）：

- [x] 讀取既有 workflow。發佈 job 原本只有 `environment: release` 與 ref 檢查，沒有等待 CodeQL / Trivy
- [x] 唯讀核對 CodeQL / Trivy 實際 run 與 check runs，包含第一次 `49697591336` / `49697591385`、第二次 `49699322984` / `49699323122`
- [x] 唯讀確認 workflow `454487747` 為 `disabled_manually`，`main` 仍為 `a3e06489b017d79a73d2e77266ef0693c41b6756`，PR2 仍為 draft
- [x] 唯讀確認 Environments 清單為空、`main` 未受 branch protection、ruleset 為空
- [x] PyYAML 解析當時工作樹內 16 個 `.github/**/*.yml` 與 `*.yaml` 成功
- [x] 以任務暫存目錄的 actionlint `v1.7.12` 搭配 shellcheck `v0.12.0`，檢查本次修改的 publish / docs workflow，通過
- [x] `release-security-gate` 腳本與 mock 測試腳本通過 shellcheck
- [x] 以 mock `gh` 模擬 gate API：fresh success、CodeQL alert failure、missing、wrong SHA、spoofed app、pagination，另加 invalid SHA、unknown ref、HEAD mismatch、sync ref；10 項皆符合預期
- [x] 確認 6 個 publish job 與 docs `build` / `deploy` 都在 checkout 後呼叫 gate，且 gate 出現在 `npm publish`、Docker login、Pages deploy 之前

本機明確未執行：

- [x] 已發布 gate，且以 `6871867` 的真實 check-runs 重放 evaluator：因兩個映像 job 失敗而 fatal 拒絕；沒有執行正式 publish／傳入發布憑證。真正發布 job 的等待流程仍待驗收後使用。
- [ ] 在映像 48 個未修復 HIGH 消失之前，任何成功的 Docker / npm 發佈
- [ ] 任何正式環境、正式主機或遠端 `main` 變更
- [ ] 重新 enable review-only upstream workflow

必須等維護者設定與後續映像修復之後才能確認：

- [ ] Branch protection、Environment reviewers、required checks 已開啟且不能 bypass
- [ ] Trivy image job 在未忽略的前提下轉為 success
- [ ] review-only sync 在合併進 `main` 並由 operator enable 之後，只開 PR、不寫 `main`
- [ ] 工作樹中另有 `security-regressions.yml`（其他變更範圍）；目前遠端 default branch 找不到該 workflow。本 gate 已把 `Node security unit checks` / `Isolated Docker lab driver` / `Guard image security scan` 列為必要 check，且該 workflow 對 main／dev push 也執行；仍需等待分支實跑結果

若 Trivy image 或 CodeQL 失敗，應把結果當審查輸入，而不是關閉掃描或對映像做全面 ignore。不可把「workflow 已寫入工作樹」說成「發佈已被 GitHub Environment 擋住」。

## 2026-12-17 最終隔離複驗

`687186707e85e5dcfd3ac60f10ee9f99b74a4098`：Node security unit checks、完整標準 Dockerfile 隔離 driver、CodeQL、Trivy filesystem／secret／config 成功。應用與 guard 的映像各 48 HIGH／0 CRITICAL，發布仍被強制阻擋。完整結果與持久化證據見 [PR2 audit](security/PR2_AUDIT.md)。沒有執行 registry push、npm publish、Pages deploy 或 main 合併。
