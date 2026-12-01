# Cockpit Tools NetGuard 魔改版使用指南（v1.4.2）

> 基于开源项目 [`jlcodes99/cockpit-tools`](https://github.com/jlcodes99/cockpit-tools) `v1.4.2` 二次定制，专为 **Antigravity 多账号严格代理隔离与防泄漏切号** 打造，与 **AI NetGuard** 配合使用。

---

## 一、定位与分工（与 AI NetGuard 的协同关系）

为了避免功能重复与端口抢占，两款工具采用清晰的双仓分工：

| 工具 | 职责范围 |
| :--- | :--- |
| **Cockpit Tools NetGuard 魔改版**（本指南对象） | 负责 Antigravity 多账号管理、账号级独立代理绑定、Fail-Closed 额度刷新 / OAuth 授权 / 唤醒任务，以及切号时保留当前项目窗口的纯净重启。 |
| **AI NetGuard**（`v0.1.10+`） | 负责 WFP 内核级硬锁、`sing-box` 多出口网关、独立指纹浏览器（`Fingerprint-Chromium`）并发多开、Windows 默认浏览器智能分流，以及对 Antigravity 的 **`外部托管 · 仅巡检`**（只读 PEB 审计）。 |

---

## 二、下载与安装

- **配套 Release 页面**：[cockpit-v1.4.2-netguard](https://github.com/henghaxiaowu/ai-netguard/releases/tag/cockpit-v1.4.2-netguard)
- **安装包文件名**：`Cockpit-Tools-NetGuard_1.4.2_x64-setup.exe`（本地原始构建产物名 `Cockpit Tools_1.4.2_x64-setup.exe`）
- **安装包大小**：`39,169,150` bytes（`37.35 MiB`）
- **SHA-256 校验值**：
  ```text
  B42AC11B03B9985E957FFA6D3169C515054E9078C268FE1AE126A831E88B4301
  ```

### 安装注意事项
1. **无需管理员权限**：安装包采用 `currentUser` 安装模式，直接双击安装即可。
2. **覆盖安装前退出旧进程**：升级或覆盖安装前，请先彻底退出正在运行的 `Cockpit Tools`（包含系统托盘图标）。
3. **Windows SmartScreen 提示**：本魔改版为个人构建，未购买商业代码签名证书。若 Windows 弹出「Windows 已保护你的电脑」，请先使用 PowerShell 校验 SHA-256 与上方完全一致后再点击 **「更多信息 → 仍要运行」**：
   ```powershell
   Get-FileHash .\Cockpit-Tools-NetGuard_1.4.2_x64-setup.exe -Algorithm SHA256
   ```

---

## 三、相比原版的核心魔改特性

### 1. 账号级独立代理绑定 + 严格 Fail-Closed 隔离
- 所有 Antigravity 的 **OAuth 登录、Token 刷新、额度查询、自动唤醒与账号导入** 请求，均强制通过绑定端口构建独立 HTTP 客户端（显式禁用系统代理与进程环境变量回退）。
- **严禁回退**：若账号未绑定代理、绑定端口未监听、或出口 IP / 国家校验失败，直接阻断请求并提示错误，绝不回退到 Windows 系统代理或本机直连。
- **防批量串号**：批量刷新多个账号额度时，每个账号各自走自己绑定的独立代理端口，不会让多账号共用同一出口 IP。

### 2. 两种独立代理来源（轻量无冲突）
本魔改版已移除内置 `sing-box` 边车，避免与本机已运行的代理内核抢占端口，支持以下两种独立来源：
- **`Clash Verge 独立端口`**：自动读取 `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev` 下的多端口 `listeners` 配置并实时探测端口活体。**禁止回退到共享默认 `7897` 端口**。
- **`自定义本地代理`**：支持填写 `http://` 或 `socks5://` 本地代理地址（例如 AI NetGuard 多出口指纹浏览器的 `127.0.0.1:17901+` 等独立端口）；禁止填写 `direct` 或 `直连`。
- **出口防漂移校验 & 防重用提醒**：支持为每个账号设置可选的 **期望出口国家码**（如 `US` / `JP` / `SG`）和 **期望出口固定 IP 或前缀**，提供 **「探测出口 IP」** 按钮即时验证；当选择已被其他账号占用的端口时，下拉列表会标注 `[已绑定: ...]` 进行提醒。

### 3. OAuth 授权与 AI NetGuard 三级无缝联动
在添加账号或发起 OAuth 授权时，弹窗顶部会强制要求选择 **「前置代理环境绑定」**，点击授权按以下三级优先级自动打开隔离浏览器：
1. 优先复用与该代理端口匹配的、**已在运行的 AI NetGuard 指纹浏览器**，直接新建标签页完成授权；
2. 否则自动调用本机已安装的 **AI NetGuard 链接分流器**（`ai-netguard.exe --open-url`）弹出选择器（可转交 AdsPower 或防泄漏浏览器）；
3. 兜底拉起临时隔离目录的无痕 Edge / Chrome，并清空继承环境变量后强制注入 `--proxy-server`。

### 4. 切号保留项目窗口 + 清理旧 `language_server` + PEB 进程审计
- **纯净切号与重启**：切号或启动默认 Antigravity 前先校验目标账号代理连通性与出口期望；随后重启默认实例并自动清理残留的默认 `language_server` 进程（不影响其他独立自定义目录实例），重新注入干净的 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` 与 `--proxy-server` 参数，同时保留当前打开的项目窗口。
- **「NetGuard 环境」专属面板**：侧边栏新增 **「NetGuard 环境」** 页面，支持：
  - 自动发现并展示 Clash Verge 多端口 Listener 状态（监听中 / 未监听）；
  - 实时扫描运行中 `Antigravity.exe` 与 `language_server` 进程的 **Windows PEB 环境变量与命令行参数**，检测 Windows 系统代理是否死链；
  - 一键 **「纯净重启默认 Antigravity」**。

---

## 四、4 步快速上手

### 第 1 步：准备独立出口端口
为每个需要隔离的 Antigravity 账号准备一个独立本地监听端口。以 Clash Verge Rev 为例，可在配置中定义多端口 `listeners`（下方端口与名称仅为示例，请按需替换为你自己的策略组或节点）：

```yaml
listeners:
  - name: Account-A-Port
    type: mixed
    port: 10801
    proxy: Proxy-US-A
  - name: Account-B-Port
    type: mixed
    port: 10802
    proxy: Proxy-JP-B
```

> 也可以使用 AI NetGuard 指纹浏览器或其它代理工具暴露的独立本地 `http://` / `socks5://` 端口（每个账号对应一个独立端口与出口）。

### 第 2 步：检查「NetGuard 环境」面板
1. 启动 **Cockpit Tools**，打开左侧导航栏 **「NetGuard 环境」**。
2. 在 **「Clash Verge 多端口 Listener 自动发现」** 区域确认各个独立端口状态为 **`监听中`**。
3. 在 **「共存与 Fail-Closed 安全策略」** 区域确认 **「严格 Fail-Closed 保护」** 已开启（默认开启），以及 `NO_PROXY` 绕过列表（默认 `localhost,127.0.0.1,::1,*.local`）。

### 第 3 步：为账号绑定独立代理
- **已有账号**：在 **「账号管理」** 页面点击目标账号的代理徽章 / 绑定按钮，选择 `Clash Verge 独立端口` 或 `自定义本地代理`，按需填写期望出口国家码（如 `US`）或固定 IP，点击 **「探测出口 IP」** 确认出口信息无误后保存。
- **新添加账号**：在 OAuth 授权或 Refresh Token 导入弹窗顶部，先在 **「前置代理环境绑定 (Fail-Closed 必选)」** 选定独立代理，再点击授权或添加账号。

### 第 4 步：一键切号与双重审计
1. 在账号列表切换目标 Antigravity 账号，Cockpit 会先核验目标代理与出口 IP，再纯净重启 Antigravity 并保留项目窗口。
2. 切号完成后，可在 **「NetGuard 环境」** 点击 **「扫描运行进程」**，确认所有活跃进程的 PEB 审计状态均为 `healthy`。
3. 若同时运行 **AI NetGuard**，建议在 AI NetGuard 的 **「应用启动环境」** 中将 Antigravity 保持为 **`外部托管 · 仅巡检`** 模式，即可实现不冲突的双重只读安全巡检。

---

## 五、配置存储与常见问题 (FAQ)

### 配置文件存放在哪里？
所有账号代理绑定与 Fail-Closed 安全策略均持久化保存在：
```text
%USERPROFILE%\.antigravity_cockpit\netguard_env.json
```

### 常见报错速查

<details>
<summary><b>提示 <code>NETGUARD_PROXY_UNBOUND</code>（未绑定代理）</b></summary>

说明当前操作的目标账号尚未绑定独立代理端口，或新增账号时未在弹窗顶部选择前置代理。请在账号卡片点击代理绑定按钮（或在授权弹窗顶部）绑定独立端口后再重试。

</details>

<details>
<summary><b>提示 <code>NETGUARD_CLASH_PORT_MISSING</code> 或列表为空</b></summary>

说明 Clash Verge Rev 尚未配置多端口 `listeners`，或配置路径未被读取到。请确认 Clash Verge 已启用多端口 `listeners`（禁止使用共享默认 `7897` 端口），或在绑定弹窗中切换为 **`自定义本地代理`** 手动输入 `http://127.0.0.1:<端口>` / `socks5://127.0.0.1:<端口>`。

</details>

<details>
<summary><b>提示端口未监听或出口国家 / IP 校验不匹配</b></summary>

1. 检查对应代理软件（如 Clash Verge 或 AI NetGuard）是否正在运行且目标节点连通；
2. 点击绑定弹窗中的 **「探测出口 IP」** 查看当前实际出口国家与 IP 是否与期望一致；
3. 如更换了节点国家，请同步更新该账号绑定中的「期望出口国家码 / 期望出口固定 IP」。

</details>

---

## 六、致谢与声明

- 本魔改版基于上游开源项目 [`jlcodes99/cockpit-tools`](https://github.com/jlcodes99/cockpit-tools)（`v1.4.2`）构建，仅增加账号级代理隔离、Fail-Closed 校验、OAuth 代理联动与 PEB 进程审计功能，不改变原版核心协议逻辑。
- 如需体验不带 NetGuard 隔离改造的原版，请前往上游仓库获取官方发行版。
