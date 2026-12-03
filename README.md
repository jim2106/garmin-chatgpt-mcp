# Garmin → ChatGPT MCP

Self-hosted, read-only Garmin Personal API tools for ChatGPT and MCP clients.
Bring your own Garmin API key and HTTPS server. No hosted account or shared key is provided.

通过 Garmin 官方 Personal API，让 ChatGPT 读取你自己的健康和运动数据。包含 MCP 服务、插件模板、部署说明和测试。独立社区项目，与 Garmin / OpenAI 无隶属关系。

## 支持的数据

| 工具 | 内容 |
|---|---|
| `get_health_summary` | 每日健康汇总 |
| `get_sleep` | 睡眠 |
| `get_heart_rate` | 心率 |
| `get_hrv` | HRV |
| `get_stress` | 压力 |
| `get_body_battery` | Body Battery |
| `get_activities` | 活动记录 |
| `sync_status` | 本服务读取状态，不代表手表同步状态 |

日期采用 Garmin 日历日期 `YYYY-MM-DD`；区间最多 31 天，活动每页最多 100 条。保留上游空值，不计算或冒充 Garmin 恢复时间。指标是否有数据取决于设备、记录和个人 API 权限。

## 开始使用

需要 Python 3.11+ 和自己已获准使用的 [Garmin Personal API Key](https://developer.garmin.com/gc-developer-program/personal/personal-api/)。本项目不会绕过 Garmin 准入，也不生成年度 Key。

```sh
python -m venv .venv
# 激活虚拟环境后：
python -m pip install -r requirements.lock
python -m pip install --no-deps -e .
python -m pytest -q
```

### Windows 本机 MCP

运行 `./setup-key.ps1`，在隐藏输入框提供 Key 和实际到期日。Key 用当前 Windows 用户 DPAPI 加密，保存在 `%LOCALAPPDATA%/GarminHealthMCP`，不能跨用户/机器直接搬用。

```sh
python -m garmin_health_mcp.server
```

将 [本机配置示例](mcp.local.example.json) 的 Python 路径改为你的虚拟环境。默认 stdio 不监听网络。`--transport local-http` 仅供可信本机测试，禁止代理到公网。

### ChatGPT 云端连接

按照 [部署说明](docs/DEPLOYMENT.md) 部署自己的 HTTPS 服务，然后在 ChatGPT 的“添加自定义 MCP 服务器”中登记自己的 `/garmin/mcp` 地址，选择 OAuth。普通本机 stdio 配置不会建立云端连接；导入插件模板也不等于云端账户已连接。产品入口以 [OpenAI 官方说明](https://developers.openai.com/plugins/quickstart) 为准。

初次绑定使用短暂开启的初始化模式。绑定成功后运行本地 `admin lock`，关闭新注册、新授权和密码入口，仅保留这一个账户现有连接的续期。不会以客户端名称或来源 IP 充当账户白名单。

[plugin/](plugin/) 是可修改的插件源码模板，地址是不可用的示例域名，必须替换为你自己的部署。它不包含任何已发布的私人插件 ID、账号凭据或可供共享使用的健康服务。

## 数据和密钥

- Garmin Key 仅保留在部署者的本机加密存储或 Linux 私有文件。
- Garmin 访问令牌仅保留在内存，到期重新用 Key 换取；不使用虚构的 Garmin refresh token。
- ChatGPT 入站连接采用独立 OAuth 凭据，与 Garmin Key 分离。
- 健康数据按需读取，不落盘缓存；接收数据的 MCP 客户端可能保存会话。
- 更新 Garmin Key 后重启服务；年度到期日与提醒需自行维护，仓库不创建个人定时任务。

接口映射见 [API](docs/API.md)，安全边界见 [SECURITY.md](SECURITY.md)。测试使用合成数据，不包含真实健康记录。MIT 许可只适用于本项目代码；Garmin 服务及第三方依赖仍适用各自条款和许可。
