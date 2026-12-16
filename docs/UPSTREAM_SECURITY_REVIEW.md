# 上游與發佈安全審查

本文件說明 DNS-Worker 在追蹤 `Oppidi/DNS-Worker` 時的審查清單、GitHub Actions 安全預設，以及**無法**靠提交 workflow 強制執行的儲存庫設定。提交這些檔案不會自動改寫 GitHub 的 branch protection、environment protection 或預設 token 權限。

本工作樹基準：`feat/hybrid-doh-hardening` @ `6e6f9e2d98eb66f86fc25398d48632d82ff5156c`。草稿 PR2 與 `main` 在本次修改中保持不變。

## 1. 本次要修正的原有風險

先前 `.github/workflows/sync-upstream.yml` 具備：

- `permissions.contents: write`
- 每 6 小時排程與 `workflow_dispatch`
- 使用未釘選的 `actions/checkout@v7` 與第三方 `aormsby/Fork-Sync-With-Upstream-action@v3.4.3`
- 將上游 `main` **直接寫入**本倉庫 `main`

這會讓未審查的上游 commit、workflow、Dockerfile、依賴與遷移，在維護者閱讀 diff 之前進入預設發佈路徑。`publish-alpha` / `publish-docker-alpha` 會在 `main` push 後發佈 alpha；若 auto-sync 寫入 `main`，發佈就可能跟著未審查內容一起跑。

新流程改為**只開審查用 PR**，分支名稱形如 `sync/upstream-<12 hex>`。它：

- 不 push `main` / 預設分支
- 不開啟 auto-merge
- 合併時停用 git hooks（`core.hooksPath=/dev/null`）
- 不執行 `npm`、`bun`、Docker build 或倉庫內腳本
- PR 標題與 body 只使用 hex SHA，不把上游 commit message 插進 shell
- 若 merge 衝突則失敗且不推送

直到這個 workflow **進入預設分支**之前，GitHub 仍會執行預設分支上的舊排程。本地修改不會停止遠端 `main` 上既有的每 6 小時直寫。

## 2. 已加入的 GitHub 安全 CI 預設

| 項目 | 檔案 | 觸發 | Token 權限 |
| --- | --- | --- | --- |
| CodeQL JavaScript/TypeScript | `.github/workflows/codeql.yml` | `main`/`dev` push、對這些分支的 PR、每週排程、手動 | job：`contents: read`、`security-events: write`、`actions: read` |
| Trivy 檔案系統 / secret / config | `.github/workflows/trivy.yml` job `filesystem` | 同上 | `contents: read`、`security-events: write` |
| Trivy 建置後映像掃描 | `.github/workflows/trivy.yml` job `image` | 同上 | 同上 |
| Dependabot | `.github/dependabot.yml` | GitHub Dependabot 服務 | 由 Dependabot 開 PR，不在此授予 write 給 PR workflow |
| 上游審查同步 | `.github/workflows/sync-upstream.yml` | 每 6 小時、手動 | workflow 預設唯讀；僅該 job 有 `contents: write` 與 `pull-requests: write` |

安全邊界：

- 使用 `pull_request`，**不使用** `pull_request_target`
- PR 上的掃描 job 沒有 write token，除了上傳 SARIF 所需的 `security-events: write`
- 來自 fork 的 PR 在 token 為唯讀時，略過 SARIF 上傳，避免失敗掩蓋掃描本身
- 所有第三方 / 官方 Action 都釘選完整 commit SHA（見第 6 節）
- Trivy 二進位從 Aqua 官方 GitHub Release `v0.77.0` 下載，並核對 SHA-256
- 映像掃描先 `docker build`，再 `docker save` 成 tarball，然後 `trivy image --input`。掃描步驟不設定、不掛載 `docker.sock`
- 映像掃描 job **不**登入 registry、**不** push
- CodeQL 使用 `javascript-typescript` 與 `build-mode: none`，分析階段不跑 `npm install` 或應用腳本

這些掃描**尚未**在 GitHub Actions 上對本變更實際跑過。本機也**沒有**執行 CodeQL。不可把「已加入 workflow」說成「CodeQL 已掃描完成」。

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

- [ ] `Dockerfile` 的 `FROM`（目前為 `node:22-bookworm-slim` 與 `oven/bun:1-slim`）是否改 digest / 標籤 / 發行版
- [ ] 是否改為以 root 執行、擴大 `apt` 套件、改 healthcheck 或暴露埠
- [ ] Trivy 映像掃描是否出現新的 HIGH/CRITICAL OS 或函式庫漏洞
- [ ] compose / deploy 檔是否把管理介面、DNS、資料庫埠改成對公網開放

### 3.4 Workflow 與權限

- [ ] 沒有新增 `pull_request_target` 並 checkout / 執行 PR 內容
- [ ] 沒有在可被 PR 觸發的 workflow 授予 `contents: write`、`packages: write`、`id-token: write` 以外的不必要權限
- [ ] 發佈與 Pages 部署仍限制在 tag / `main` / `dev`，且拒絕 `sync/*`
- [ ] Action 參考仍為完整 SHA，而不是可移動 tag
- [ ] 沒有把 `secrets.*` 傳給不受信任的步驟或 Docker build-arg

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

- [ ] CodeQL、Trivy filesystem、Trivy config、Trivy image 在該 PR 上已成功或已記錄可接受的例外
- [ ] 至少一位維護者完成上述清單
- [ ] 合併目標是受保護分支，且不是由 sync workflow 直接寫入
- [ ] 合併後才允許 tag / alpha / 文件部署進入發佈閘門

## 4. 發佈閘門

Workflow 內已做的限制：

- 穩定版 npm / Docker：只接受 `v*` tag push；`workflow_dispatch` 只接受預設分支或 `v*` tag
- Alpha npm / Docker：只接受 `refs/heads/main`
- Canary npm / Docker：只接受 `refs/heads/dev`
- 文件 Pages：只接受 `main` 或 `dev`
- 上述發佈 / 部署 job 若 ref 為 `sync/*`、`upstream-sync*`、`upstream/*` 會失敗
- 發佈 job 維持 `contents: read`；Pages 部署 job 才有 `pages: write` 與 `id-token: write`
- 發佈仍綁 `environment: release`；是否需要人工核准，取決於 GitHub Environment 設定

Workflow **不能**取代下列閘門。未完成設定前，不應把安全 CI 當成已生效的合併阻擋。

建議的發佈順序：

1. 上游或功能變更以 PR 進入，不直推受保護分支
2. 完成第 3 節清單
3. 必要檢查通過：CodeQL、Trivy filesystem、Trivy image，以及既有測試
4. 人工核准後合併
5. 僅在合併後的 `main` 發佈 alpha；僅在 `dev` 發佈 canary；僅在審核後的 `v*` tag 發佈穩定版
6. 正式環境映像升級與資料庫備份在 GitHub 發佈之外另行授權，不由這些 workflow 自動部署到正式主機

## 5. 儲存庫設定（維護者必須手動完成）

以下項目無法靠提交檔案強制生效：

1. **預設分支**：確認 default branch 是預期的 `main`。排程 workflow 只在預設分支上的檔案版本執行。
2. **啟用 Actions**：若這是 fork，GitHub 可能停用來自上游的 workflow；需在 Actions 設定中明確啟用本倉庫的 workflow。
3. **Workflow 預設權限**：Settings → Actions → General → Workflow permissions 設為 **Read repository contents and packages permissions**。不要允許 Actions 建立或核准 PR 以外的額外寫入，除非另有審查。本倉庫的 sync job 需要能開 PR；若關閉「Allow GitHub Actions to create and approve pull requests」，審查 PR 會建立失敗。
4. **禁止不安全的 PR 觸發組合**：不要新增會在 `pull_request_target` 或 `workflow_run` 中 checkout PR head 的 workflow。
5. **Branch protection / ruleset（`main`，以及若使用則 `dev`）**：
   - Require a pull request before merging
   - Require approvals（建議至少 1）
   - Dismiss stale reviews
   - Require conversation resolution
   - Require status checks：`Analyze JavaScript/TypeScript`、`Filesystem, secret, and config scan`、`Built image scan without docker.sock`，以及專案既有測試 job（若已存在）
   - Require branches to be up to date before merging
   - Do not allow bypassing the above settings（對管理員亦建議關閉或嚴格限制）
   - Block force pushes
   - Restrict deletions
   - 不要啟用對 `main` 的 auto-merge 規則給 sync bot
6. **Tag protection**：保護 `v*`，僅允許維護者建立發佈 tag。
7. **Environment `release`**：加入 required reviewers；限制可部署的 branch / tag。未設定時，workflow 裡的 `environment: release` 不會自動擋住發佈。
8. **Environment `github-pages`**：限制部署來源為 `main` / `dev`。
9. **Secret 範圍**：`NPM_TOKEN`、`DOCKERHUB_TOKEN` / `DOCKER_TOKEN`、`DOCKERHUB_USERNAME` 只放在 `release` environment，不要放成可被任意 workflow 讀取的寬鬆 repo secret（若目前是 repo secret，至少用 environment 保護發佈 job）。
10. **Code scanning**：在 Settings → Code security 啟用 code scanning，否則 SARIF 上傳會失敗。GitHub Advanced Security / code scanning 是否可用，取決於倉庫可見性與方案，workflow 無法自行開啟帳單或授權。
11. **Dependabot**：啟用 Dependabot alerts 與 Dependabot security updates。`dependabot.yml` 只描述 version updates。
12. **Secret scanning / push protection**：在儲存庫安全設定中啟用。Trivy secret scan 不能取代 GitHub secret scanning。
13. **舊 sync 排程**：在本變更合併進預設分支並確認新 workflow 已啟用之前，舊的直寫 `main` 排程仍可能繼續跑。合併後應到 Actions 確認舊 run 已停止，且新 job 只開 PR。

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

未再使用：`aormsby/Fork-Sync-With-Upstream-action`。

Dependabot 之後若更新 Action SHA，仍須重新 `git ls-remote` 核對，不可只接受浮動 tag。

## 7. 本機已做與尚未做的驗證

本節在實作完成後由執行者依實際指令結果勾選。未跑過的項目保持未完成，不得改寫成已通過。

本機已完成（2026-12-16，本安全工作樹，未 commit / 未 push）：

- [x] 讀取既有 workflow / dependabot。原 `sync-upstream.yml` 確實以 `contents: write` 每 6 小時直寫 `main`
- [x] `git ls-remote` 核對第 6 節官方 tag 與 peeled commit SHA
- [x] 讀取 Aqua `trivy_0.77.0_checksums.txt`，把 Linux-64bit / Linux-ARM64 checksum 寫入 composite action
- [x] PyYAML 解析 `.github/**/*.yml` 與 `.github/**/*.yaml` 全部成功
- [x] 將 actionlint `v1.7.12` 下載到任務暫存目錄並核對官方 SHA-256 `aba9ced2dee8d27fecca3dc7feb1a7f9a52caefa1eb46f3271ea66b6e0e6953f`；對 `.github/workflows/*.yml` 執行通過
- [x] 將 shellcheck `v0.12.0` 下載到任務暫存目錄並核對 GitHub API digest `sha256:c014f7e5f766d68c9ce6f2cd322f8c2b7e531dc7ad7f008b30ec76b6d606a307`；actionlint 搭配 shellcheck 再次通過；composite action 腳本 shellcheck 通過
- [x] 確認所有 `uses:` 都是已核對的 40 字元 commit SHA 或本倉庫 composite action
- [x] 確認 workflow 文字中沒有 `pull_request_target`
- [x] 確認 sync workflow 只 push `refs/heads/sync/upstream-<sha>`，沒有 `gh pr merge`

本機明確未執行：

- [ ] CodeQL 分析。本機沒有 `codeql` CLI，也沒有 GitHub Actions run
- [ ] Trivy filesystem / secret / config / image 掃描。本機沒有 `trivy` CLI；未做映像建置掃描
- [ ] 任何 GitHub Actions workflow run
- [ ] 任何正式環境、正式主機或遠端 `main` 變更

必須等 GitHub Actions、預設分支與維護者設定之後才能確認：

- [ ] CodeQL 實際分析與 code scanning 上傳
- [ ] Trivy filesystem / secret / config / image 在 ubuntu runner 上的實際結果
- [ ] 新 sync workflow 只開 PR、不寫 `main`
- [ ] 舊的 6 小時直寫排程已停止
- [ ] Branch protection、Environment reviewers、code scanning、Dependabot alerts 已開啟
- [ ] 第一次 HIGH/CRITICAL 或 secret 結果是否需要例外處理（例如基礎映像尚未修補的 OS CVE）

若 Trivy 或 CodeQL 在預設分支第一次執行失敗，應把結果當審查輸入，而不是關閉掃描。不可把「workflow 已寫入工作樹」說成「掃描已通過」。
