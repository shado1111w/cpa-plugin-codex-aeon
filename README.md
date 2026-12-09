# cpa-plugin-codex-aeon

将 Codex Cloud App Server Backend (`https://codex-cloud-backend.chatgpt.com/grpc` 的 `aeon_child` 流协议) 改造为 [CLIProxyAPI (CPA)](https://github.com/router-for-me/CLIProxyAPI) 原生动态库插件，极简实现，支持 **CLI Proxy API Management Center (CPAMC)** 内置管理界面。

## 核心能力

- **AT / RT 便捷导入**：
  - 支持在 CPAMC 界面一键同步 **CPA 现有 Codex OAuth 凭据**（经 `host.auth.list` / `host.auth.get` 读取，不改动原文件）。
  - 支持在 CPAMC 界面手动/批量导入：`AT + RT`、**仅填 RT 自动换 AT**、粘贴 `auth.json` / ChatGPT `session` JSON（支持 `accessToken`）、批量行或 JSON 数组。
  - 自动 OAuth 续期（`https://auth.openai.com/oauth/token`）。
- **动态拉取模型目录与快速模式**：
  - 自动通过上游 `DiscoveryService/ListModels` 拉取最新可用模型与支持的思考等级（保留用户自定义的开关、默认思考等级和最高上限；无凭据或网络不可达时优雅回退至内置 8 个模型），亦可在 CPAMC 界面随时点击「从上游同步模型」。
  - 默认在 `/v1/models` 中自动为每个已启用模型追加 `-fast` 与 `-ultrafast` 变体（如 `gpt-6.2-sol-fast`、`gpt-6.2-sol-ultrafast`，支持与思考后缀组合如 `gpt-6.2-sol-fast(high)`），方便第三方客户端直接选择快速模式；可在 CPAMC 界面或配置项 `expose_speed_models: false` 关闭。
- **思考努力程度 (Reasoning Effort)**：
  - 完整支持 `low` / `medium` / `high` / `xhigh` / `max` / `ultra`。
  - 支持模型后缀（如 `gpt-6.2-sol(xhigh)`、`gpt-6.2-sol(ultra)`）、CPA `ThinkingApplier`、请求参数（`reasoning_effort` / `reasoning.effort` / `output_config.effort` / `thinking`）及每模型默认思考等级配置。
- **多协议原生执行**：
  - 原生支持 `openai`（Chat Completions）、`openai-response`（Responses，支持 `previous_response_id` 与 `store`）、`claude`（Anthropic Messages），含流式思考摘要与动态工具调用（`Prewarm.dynamicTools` + `RespondServerRequest`）。

## 构建与安装

### 本机构建（macOS / Linux）

```bash
make test
make build
```

构建产物位于 `dist/codex-aeon.dylib`（macOS）或 `dist/codex-aeon.so`（Linux）。

### Docker 构建 Linux 插件

```bash
docker build --platform linux/amd64 -f Dockerfile.build --output type=local,dest=dist .
```

### 在 CPA 中启用

1. 将编译好的 `codex-aeon.so` / `codex-aeon.dylib` / `codex-aeon.dll` 放入 CPA 的 `plugins/` 目录。
2. 在 CPA `config.yaml` 中启用插件：

```yaml
plugins:
  enabled: true
  dir: plugins
  configs:
    codex-aeon:
      enabled: true
```

3. 重启 CPA 后，在 **CLI Proxy API Management Center (CPAMC)** 侧边栏打开 **Codex Aeon**（路径 `/v0/resource/plugins/codex-aeon/console`），即可一键导入 AT/RT、管理模型与默认思考努力程度并进行连通测试。
