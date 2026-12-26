# AGENTS.md — pm-verify & ProofMesh 契约验证硬规范（≤80 行）

1. **95% 核心在 CLI，5% 薄壳在 MCP**：所有契约校验、漂移审计、故障注入与回执逻辑写在 `pm_verify/` 核心模块；`pm_verify/mcp_server.py` 仅做无状态 JSON-RPC 转发，禁止写入业务逻辑。
2. **契约与用例 100% 数据驱动**：新增接口规范写进 `contracts/specs/*.json`，新增联调/恢复用例写进 `contracts/scenarios/*.json`，禁止在业务仓复制夹具或新建几百行手写 Mock。
3. **测试与生产物理隔离**：本工具永不作为生产依赖被 `ProofMesh`/`Verifier`/`Web`/`Client` 引入；禁止读取宿主真实 `PROOFMESH_TOKEN`、`PM_VERIFY_RECEIPT_KEY`、`GOLDBACH_TOKEN` 或 `~/.config/proofmesh/`。
4. **安全红线（Fail-Closed）**：
   - 本工具仅允许连接 `127.0.0.1` / `[::1]` / `localhost`，拒绝一切公网域名与 HTTP 3xx 重定向；
   - 全部 MCP 工具固定使用 `pmv_*` 前缀，物理隔离于 ProofMesh 业务 `POST /mcp`；
   - 严禁将 `L0_CONTRACT` / `L1_SYNTHETIC` 回执伪装为 `L3_RELEASE_GATE`。
5. **代码体量与零跳过纪律**：新测试文件 `<= 500` 行；禁止新增无标签 `#[ignore]` 或静默跳过。
6. **常用验收命令**：
   - `python -m unittest discover -s tests -v`（运行全部核心+安全红队+MCP stdio 端到端自测）
   - `python -m pm_verify.cli scenario --all`（运行全部声明式场景并产出回执）
   - `python -m pm_verify.cli drift --sources <17仓目录>`（扫描全组织跨仓漂移、重复夹具与测试膨胀）
