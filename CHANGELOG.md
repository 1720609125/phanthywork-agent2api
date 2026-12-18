# Changelog

## 0.1.0

- 新仓库首个版本：独立重建的 PhanthyWork Agent2API 插件源码树。
- 数据面、对话面与伴随上报统一 PhanthyWork 桌面客户端 2.56.1 + Claude Code 2.1.346 内核画像。
- 对话固定 `POST /v1/messages?beta=true`，注入桌面请求体参数与 `desktop-inference-v2` 证明，同一会话复用 `x-claude-code-session-id`。
- 对话结束后 best-effort 上报 `usage/requests`、`task_quality` 与 `response_feedback`。
- 支持网页登录、手动凭据登录、模型目录、钱包/套餐额度与每日签到。