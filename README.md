# UFI001C 独立网关 · x64 Windows 单文件安装包

在没有 MyPublicWiFi 的 Windows 10/11 x64 电脑上，用一个 EXE 建立手机经 UFI001C 热点上网的通路：
手机 → UFI001C（USB RNDIS）→ 自写 x86 网关 → Intel AX101 Wi-Fi → 公网。

不用 ICS，不改 AX101 的 IP／路由／DNS，不附带 MPW、ADB 或任何热点软件。

## 仓库内容

| 路径 | 说明 |
|---|---|
| `UFI001C-Gateway-Setup-x64.exe` | 已核验的 x64 单文件安装包（342,528 B，SHA-256 `232ebe16d26c94bb2326f7746921bca4961ff8a814101da7181da861d806a761`） |
| `source/` | 该安装包的完整源码、构建脚本与离线测试 |
| `source/SHA256SUMS` | `source/` 下各文件的 SHA-256 清单 |
| `LICENSE` | MIT，仅覆盖源码 |

## 它做什么

- 按需安装原厂 **x64 `ndisrd` 3.4.0.1** 与配套 **x86 `ndisapi.dll`**，部署自己的 x86 网关进程；
- 注册 `UfiGatewaySvc`，自动启动，以低权限 LocalService 运行；
- 仅在确认下游缺少 `192.168.5.1/24` 且不冲突时添加该地址，并登记撤回方式；
- 卸载时移除归属本软件的服务、文件、登记与自建私网地址，恢复此前下游 DHCP 设置；检测到外部更改即停止，不覆盖。

## 使用前提

- Windows 10/11 x64，具备 Intel AX101 无线网卡；
- UFI001C 已配好桥接热点，手机侧走 USB RNDIS；
- 电脑先能通过 AX101 正常上网。

**建议在一台从未安装过 MyPublicWiFi、未预装 WinpkFilter 的机器上验证。** 安装系统网络过滤驱动时 Windows 可能短暂重新绑定网卡。

## ⚠️ 第三方驱动组件授权提示

**请务必先读这一节。**

仓库根目录的 `UFI001C-Gateway-Setup-x64.exe` **内嵌了 WinpkFilter 3.4.0.1 的 `ndisapi.dll` 与 `ndisrd` 驱动组件**（`ndisapi.dll`、`ndisrd.sys`、`ndisrd.cat`、`ndisrd_lwf.inf`）。

- 这些组件的著作权属于其原作者，**不在本仓库的 MIT 授权范围内**；
- 本仓库对其再分发依据是项目所有者转述的原厂许可，**没有随附正式的书面授权文件**；
- 因此，你下载或使用该 EXE 时，需要**自行向原厂确认你的使用与再分发权利**；
- 只使用 `source/` 里的**源码**不涉及上述问题——源码是 MIT，但构建时你仍需自备合法取得的 `ndisapi.dll` 与驱动目录。

如果你不能确认授权，**请只取源码，不要下载那个 EXE**。

## 从源码重建

需要 Windows x64、Python 3、.NET Framework 4.x，以及自行提供的 WinpkFilter 3.4.0.1 x86 `ndisapi.dll` 和 x64 驱动目录（`ndisrd_lwf.inf`、`ndisrd.cat`、`ndisrd.sys`）。这些输入的哈希固定在 `source/standalone/build_setup.py` 中。

```text
python -I -B -X utf8 source/standalone/build_setup.py --dll <path-to-ndisapi.dll> --driver <path-to-driver-directory>
```

构建过程会跑网关与安装包的 `--selftest`、模拟网络事务，并从最终 EXE 独立读回所有嵌入资源的 SHA-256。**这些离线测试不执行安装、不使用真实网卡转发。**

## 验收边界

构建通过、离线自测通过、`UfiGatewaySvc` 显示 Running —— 都**不等于**验收通过。

完整验收需要在目标硬件上依次记录：

1. 干净机器实际安装；
2. 真实重启 Windows；
3. 手机关闭移动数据、连 UFI 热点，浏览器打开新请求的公网 HTTPS 页面并看到正文；
4. 卸载；
5. 卸载后电脑网络恢复正常。

这几项尚未全部完成，请不要把本项目当作已验证的生产工具。

## 已知限制

- 不是就地升级工具：已装旧版网关、同名服务、旧安装目录，或已有不同／不完整的 WinpkFilter 时，安装器会拒绝覆盖。
- 安装器本身**没有发布者代码签名**，Windows 会提示未知发布者。
- WinpkFilter 是全系统网络组件，Windows 没有可靠的独占引用证明，因此卸载和安装失败回滚会**保留已注册的驱动**，即使它最初由本包装入。这是为了避免误删其他软件可能共用的驱动。
- 应用日志 110 只代表私网侧已就绪，不代表手机能上公网。

## 隐私说明

本仓库源码中的网卡 GUID、测试用 MAC／DHCP XID、本机 MPW DLL 路径均已替换为合成或可移植值。安装器使用 `UFI_STANDALONE` 分支；被排除的旧控制台分支不参与构建。

## 许可证

源码采用 [MIT](LICENSE)。内嵌的第三方驱动组件除外，详见上面的授权提示。
