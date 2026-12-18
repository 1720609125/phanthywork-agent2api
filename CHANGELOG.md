# Changelog

## 0.1.2

- 修复同一对话切换账号/设备时复用旧 `claude_session` UUID 的问题：会话状态现在绑定 `installationId` + `accountScope`，任一变化都会生成新的 `x-claude-code-session-id` 并覆盖状态。
- 旧版未带绑定字段的会话状态会被视为不匹配，首次对话自动迁移为新 UUID + 绑定信息。
- 新增 E2E：同一对话切换到另一个账号/设备后，`task_quality.sessionId` 与新的 `/v1/messages` 会话一致，且同账号内后续轮次继续复用新会话。

## 0.1.1

- 对话前强制预检 `POST /api/phanthy_code/task_quality`：发送与桌面端空批次一致的空 `events` 心跳，必须 HTTP 2xx 且响应包含 `schemaVersion: 1` 与 `acknowledged` 数组。
- 预检失败直接返回 `task_quality_preflight_failed` 并中止本轮对话，不会发出 `/v1/messages`；401 时先刷新凭据重试一次预检。
- 对话后的 `task_quality` 完整事件批次复用同一响应校验逻辑，仍为 best-effort。

## 0.1.0

- 新仓库首个版本：独立重建的 PhanthyWork Agent2API 插件源码树。
- 数据面、对话面与伴随上报统一 PhanthyWork 桌面客户端 2.56.1 + Claude Code 2.1.346 内核画像。
- 对话固定 `POST /v1/messages?beta=true`，注入桌面请求体参数与 `desktop-inference-v2` 证明，同一会话复用 `x-claude-code-session-id`。
- 对话结束后 best-effort 上报 `usage/requests`、`task_quality` 与 `response_feedback`。
- 支持网页登录、手动凭据登录、模型目录、钱包/套餐额度与每日签到。