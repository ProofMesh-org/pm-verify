# `pm-verify` + `pm-verify-mcp`

ProofMesh 跨仓**单一事实源契约验证工具**：**95% 无状态 CLI 核心 + 5% 纯标准库 stdio MCP 薄壳**（Python 3.10+ 零第三方依赖，Windows / macOS / Linux 开箱即用）。

> 本公开仓库仅收录 ProofMesh **公开仓库**契约规范；如需在本地校验私有扩展仓库，可通过 `--overlay <path>` 叠加本地私有契约目录（私有文件永不进入本仓）。

---

## 架构定位

```text
contracts/                        <-- 单一契约、公开版发布矩阵 BOM、消费台账与声明式场景
   ├── pm-verify       (95% 核心) <-- 人类终端 & GitHub Actions CI 直接调用
   └── pm-verify-mcp   ( 5% 薄壳) <-- Coding Agent 通过 stdio JSON-RPC 调用（全部 pmv_* 前缀）
```

- **测产物理隔离**：作为外挂工具仓存在（例如在主仓以 submodule 挂载于 `tools/pm-verify`），不进入任何生产二进制或容器镜像。
- **五道 Fail-Closed 安全护栏**：仅允许连接回环地址（`127.0.0.1` / `::1` / `localhost`，防 DNS Rebinding 与 3xx 重定向）、强制清洗真实环境变量、拒绝任何真实 Token（仅允许 `pmsynth_*` 合成凭据）、默认隔离降权通知。

---

## 快速上手（CLI）

```bash
# 1. 查询精简契约、权限矩阵与已知雷区
python -m pm_verify.cli query dispatch_guard
python -m pm_verify.cli query get_verification_job

# 2. 副作用审计（自动抓出 get_verification_job(job_id)、reconcile、TTL=0、dry_run=False 陷阱）
python -m pm_verify.cli audit-effects --calls-json '[{"target":"get_verification_job","args":{"job_id":"vj_1"}},{"target":"pm-goldbach-adapter reconcile"}]'

# 3. L0 毫秒级跨版本契约校验（立刻抓出旧 Host 42f7ba38 400 拒收 evidence_level）
python -m pm_verify.cli validate --contract-id rest.v4.projects.dispatch_guard.acquire \
  --target-pin daemon-42f7ba38 \
  --payload-json '{"delivery_id":"d1","work_version":1,"lease_epoch":1,"content_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","evidence_level":"l2_merged"}'

# 4. 运行全部声明式场景（权限矩阵 + 幂等三连击 + 真实 HMAC-SHA256 + 断连恢复 + 归档校验）并输出防篡改回执
python -m pm_verify.cli scenario --all --receipt-out ./verification-receipt.json

# 5. 对本地克隆的 ProofMesh 公开仓执行真实源码反向契约零漂移核对
python -m pm_verify.cli sync-check --sources /path/to/sources

# 6. 生成或校验 DEC-36 兼容的测试文件行数冻结棘轮（新测试 <= 500 行，存量只减不增）
python -m pm_verify.cli ratchet --repo . --max-lines 500
python -m pm_verify.cli ratchet --repo /path/to/ProofMesh-Adapter-Goldbach --generate

# 7. 对本地克隆的 ProofMesh 公开仓执行真实漂移、重复夹具与测试膨胀体检
python -m pm_verify.cli drift --sources /path/to/sources --max-test-loc 500
```

---

## 接入 AI Coding Agent（`.mcp.json` 配置模板）

> 重要：开发工作区默认仅挂载 `pm-verify-mcp`，与生产协作 `proofmesh-client mcp` 物理分轨。

```json
{
  "mcpServers": {
    "pm-verify-mcp": {
      "command": "python",
      "args": ["-m", "pm_verify.mcp_server"],
      "cwd": "./tools/pm-verify"
    }
  }
}
```

暴露的 9 个 `pmv_*` 工具（均带 MCP 2025-11-25 `annotations` 只读/非公网标注）及原生 `pmv://contracts/*` Resources：
- `pmv_contract_query`（ReadOnly）
- `pmv_audit_side_effects`（ReadOnly）
- `pmv_validate_payload`（ReadOnly · L0）
- `pmv_source_sync_check`（ReadOnly · 源码反向提取与零漂移校验）
- `pmv_drift_audit`（ReadOnly）
- `pmv_test_ratchet`（ReadOnly · DEC-36 测试行数冻结棘轮）
- `pmv_scenario_run`（LocalMutate · L1 隔离沙箱 + `POST /mcp` JSON-RPC 2.0 探针）
- `pmv_probe_loopback`（LocalMutate · 严限回环）
- `pmv_receipt_export`（LocalMutate · 导出带 SHA-256 的 PR 验证回执）

---

## 运行自测（含安全红队压测 + MCP stdio 端到端实测）

```bash
python -m unittest discover -s tests -v
```
