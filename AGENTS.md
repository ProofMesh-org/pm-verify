# AGENTS.md — pm-verify 开发约定

1. **共享逻辑**：契约校验、漂移审计、故障注入与回执逻辑优先在 `pm_verify/` 核心模块实现，CLI 和 MCP 复用同一实现；MCP 层负责 JSON-RPC 交互。
2. **契约与用例**：跨仓共用的接口规范放在 `contracts/specs/`，适合声明式描述的联调与恢复场景放在 `contracts/scenarios/`；业务特有测试和复杂行为按需要直接编写，避免无收益的重复夹具。
3. **测试与生产物理隔离**：本工具永不作为生产依赖被 `ProofMesh`/`Verifier`/`Web`/`Client` 引入；禁止读取宿主真实 `PROOFMESH_TOKEN`、`PM_VERIFY_RECEIPT_KEY`、`GOLDBACH_TOKEN` 或 `~/.config/proofmesh/`。
4. **安全红线（Fail-Closed）**：
   - 本工具仅允许连接 `127.0.0.1` / `[::1]` / `localhost`，拒绝一切公网域名与 HTTP 3xx 重定向；
   - 全部 MCP 工具固定使用 `pmv_*` 前缀，物理隔离于 ProofMesh 业务 `POST /mcp`；
   - 严禁将 `L0_CONTRACT` / `L1_SYNTHETIC` 回执伪装为 `L3_RELEASE_GATE`。
5. **有效测试**：保留能发现实际回归的测试；按职责组织文件，确需跳过的测试记录原因，不按行数或目录形状评判质量。
6. **常用验收命令**：
   - `python -m unittest discover -s tests -v`（运行全部核心+安全红队+MCP stdio 端到端自测）
   - `python -m pm_verify.cli scenario --all`（运行全部声明式场景并产出回执）
   - `python -m pm_verify.cli drift --sources <17仓目录>`（检查跨仓契约漂移和重复夹具）
