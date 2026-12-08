# Anthropic Policy Watch（云端 GitHub Actions 零触碰监测）

在云端 GitHub Actions（`ubuntu-latest`）定时监测 Anthropic 公开合规与地区政策页面变动，将归一化文本快照与变更 Diff 沉淀到本仓库及 GitHub Issues，供本地巡检脚本仅通过 `api.github.com` 被动读取状态，全程零本机直连官网。

## 1. 为什么采用「云端零触碰」架构

- **避免本地客户端直接探测**：在个人电脑上用普通脚本直接抓取官网容易产生非浏览器 TLS 指纹或网络路径关联；由 GitHub Actions 云端容器代为定时检测，与个人设备及日常网络完全物理隔离。
- **每周自动巡检时间线（UTC / JST）**：
  1. **每周一 `02:30 UTC`（东京时间 `11:30`）**：GitHub Actions 自动抓取以下公开页面，剥离 `<script>` / `<style>` / `<noscript>` / 注释与动态属性并归一化空白后，与 `snapshots/<slug>.txt` 对比：
     - `supported-regions`: `https://www.anthropic.com/legal/supported-regions`
     - `usage-policy`: `https://www.anthropic.com/legal/aup`
     - `consumer-terms`: `https://www.anthropic.com/legal/consumer-terms`
  2. **仅在有实质变动时开 Issue**：首次初始化基线仅自动提交 `snapshots/`，**不会**误开告警 Issue；后续仅当已有旧快照且归一化正文发生实质变化时，提交快照并创建带 `policy-change` 标签的 Issue（附带最多 120 行的 `unified_diff` 摘要与原链接）。
  3. **每周一 `12:00 JST`**：本地巡检脚本仅查询 `https://api.github.com/repos/<owner>/<repo>/issues?labels=policy-change&state=open`，发现未关闭的 `policy-change` Issue 即触发本地提醒。

## 2. 本地防呆保护锁与异常页拦截

`scripts/check_policy_pages.py` 仅使用 Python 3 标准库，且内置三层防护：
- **云端执行硬锁**：必须检测到环境变量 `GITHUB_ACTIONS == "true"` 才允许执行真实 HTTP 请求（无任何本地命令行绕过参数）；
- 在本机直接运行 `python3 -B scripts/check_policy_pages.py` 会立即拒绝联网，返回非零退出码并提示：`禁止在本机直连探测 Anthropic 官网，仅限 GitHub Actions 云端运行（需 GITHUB_ACTIONS=true）`；
- **全页校验后原子落盘**：所有页面均先在内存中抓取、剥离脚本/动态属性并校验最小正文长度（≥800 字符、≥15 行）且未命中 Cloudflare/反爬质询页特征后，才使用临时文件 + `os.replace` 原子写入 `snapshots/*.txt` 与 `manifest.json`；任意单页失败则全量中止、零写入。

## 3. 启用步骤

1. **推送本仓库至 GitHub（Public，零私人信息或密钥）**：
   确认仓库 **Settings → Actions → General → Workflow permissions** 允许 workflow 写入（workflow 文件本身已声明最小权限 `contents: write` 与 `issues: write`）。
2. **手动触发首次基线初始化**：
   在 GitHub 仓库 **Actions → Watch Anthropic Policy Pages → Run workflow** 执行一次。工作流会自动创建 `snapshots/*.txt` 与 `snapshots/manifest.json` 并提交回仓库，本次初始化不会打开 `policy-change` 告警 Issue。
3. **在本地配置 `policy-watch-config.json`（可选，Public 仓库免 Token）**：
   文件路径：`~/.local/state/claude-risk-audit/policy-watch-config.json`（权限 `0600`）：

```json
{
  "supported_regions_repo": "KaiSky0823/anthropic-policy-watch"
}
```

人工核查确认新政策无风险后，在 GitHub 关闭对应 `policy-change` Issue，下次周检即自动恢复正常状态。

## 4. 本地离线测试（零网络请求）

本机仅允许运行纯离线单元测试与内置 `--self-test`（静态 HTML 夹具 + 临时目录，加 `-B` 避免生成 `__pycache__`）：

```bash
python3 -B -m py_compile scripts/check_policy_pages.py tests/test_check_policy_pages.py
python3 -B -m unittest discover -s tests -v
python3 -B scripts/check_policy_pages.py --self-test
```
