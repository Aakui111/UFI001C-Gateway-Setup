# 一种低成本共享寰宇 giwifi 的方法

## 心路历程

天下苦 giwifi 的设备限制久矣。

一台电脑只能自己上网，手机想用就得另想办法——这种事在宿舍里天天发生。

所以我把高中时买的随身 Wi-Fi 翻出来用上了：它是 UFI001C，本身能开热点、插卡也能自己上 4G——但那用的是它自己的流量，不是我要的校园网。我要的是让手机蹭上电脑那条已经登录的校园网连接。于是我把它接在 Windows 电脑上，写了一个网关进程，让手机的流量从 UFI001C 进来，再由电脑的 Intel AX101 转发出去。

最后做成了这个单文件安装包。

## 先说清楚：什么时候需要刷机，什么时候不需要

**如果你只是想让手机有网 —— 不需要刷机，也不需要这个 EXE。**

原厂 UFI001C 本来就是 4G 随身 Wi-Fi：插上 SIM 卡、开机、手机连它的热点，就能直接走它自己的 4G 上网。这是它出厂就有的功能，零改动。

**这个 EXE 解决的是另一个问题：让手机的流量走电脑的校园网出口。**

宿舍里的 giwifi 按设备数限制，一台电脑登录了，手机就连不上。要把手机的流量塞进电脑那条已登录的连接，才需要下面这套东西——因为原厂固件做不到这件事：

- 原厂热点发出的流量会被固件 NAT 到它自己的 4G，不会交给别人；
- USB 的「网络共享」是单向的：设备把网共享给电脑，不是电脑共享给设备；
- 原厂没有 AP 与 USB 之间的二层桥，也没有 root 可以改。

所以原厂固件的 UFI001C 用不了这个 EXE。要用它，得先把板子刷成 Linux：

### 刷机路线（本仓库不提供，见配套仓库）

- 原厂 Android → **OpenStick Debian 11 Bullseye**（MSM8916，内核 `5.15.0-handsomekernel+`，aarch64）；
- 刷机走 EDL + lk2nd Fastboot：先做整机 eMMC 备份，再写 OpenStick GPT、Debian rootfs、UFI001C 专用 boot 镜像，最后推 32 个 modem / WCNSS / MBA 固件到 `/lib/firmware/`；
- 刷完还要修 USB gadget：HandsomeMod 的 `gc_rndis.c` 定义了 `f_os_desc` 却没传给 `usb_create_function`，RNDIS 接口的 `compatible_id` 是 8 个 NUL，Windows 认不出，报 Code 28。必须在 `gc -e` 绑定 UDC **之前**把 `RNDIS` / `5162001` 写进 `os_desc/interface.rndis`；
- 再用 NetworkManager 建三个配置：`br0` 网桥、`usb0` 做网桥从属、`wlan0` 做 AP，把 `wlan0` 和 `usb0` 桥在一起。

**刷机不可逆。** OpenStick 会重写 GPT 和整条引导链，原厂安卓不再兼容；唯一能回滚的是刷机前那份整机 eMMC 镜像，外加与之匹配的 loader。没有这份备份就别动手。

这套流程和产物**不在本仓库**，单独放在配套仓库：

### 👉 [UFI001C-OpenStick-Flash-Log](https://github.com/Aakui111/UFI001C-OpenStick-Flash-Log)

那份记录里有硬件基线、EDL 整机备份、GPT 与 rootfs 刷写、USB gadget 从 Code 28 到能用的三个根因、板端桥接，以及踩过的坑和至今没解决的问题。

仓库里的 EXE 只做 Windows 那一半。

## 它是什么

在已经刷好机的 UFI001C 和一台 Windows 10/11 x64 电脑之间，用一个 EXE 建立手机上网通路：

手机 → UFI001C 的 AP（`wlan0`）→ `br0` → `usb0` → USB RNDIS → 自写 x86 网关 → Intel AX101 Wi-Fi → 公网。

不用 ICS，不改 AX101 的 IP／路由／DNS，不附带 MPW、ADB 或任何热点软件。

## 仓库内容

| 路径 | 说明 |
|---|---|
| `UFI001C-Gateway-Setup-x64.exe` | 已核验的 x64 单文件安装包（342,528 B，SHA-256 `232ebe16d26c94bb2326f7746921bca4961ff8a814101da7181da861d806a761`） |
| `source/` | 该安装包的完整源码、构建脚本与离线测试 |
| `source/SHA256SUMS` | `source/` 下各文件的 SHA-256 清单 |
| `LICENSE` | MIT，仅覆盖源码 |

## 它做什么

只做 Windows 侧，不碰板子：

- 按需安装原厂 **x64 `ndisrd` 3.4.0.1** 与配套 **x86 `ndisapi.dll`**，部署自己的 x86 网关进程；
- 注册 `UfiGatewaySvc`，自动启动，以低权限 LocalService 运行；
- 仅在确认下游缺少 `192.168.5.1/24` 且不冲突时添加该地址，并登记撤回方式；
- 卸载时移除归属本软件的服务、文件、登记与自建私网地址，恢复此前下游 DHCP 设置；检测到外部更改即停止，不覆盖。

## 使用前提

**Windows 侧**

- Windows 10/11 x64，具备 Intel AX101 无线网卡；
- 电脑先能通过 AX101 正常上网。

**下游设备侧**（需自行完成）

需要一块**能把客户端二层帧原样交到 Windows 网卡**的 AP。本仓库的做法是用刷了 OpenStick Debian 的 UFI001C：

- `wlan0` 与 `usb0` 都桥在 `br0` 上且 `carrier=1`；
- AP 已能发射并接受手机接入；
- USB 插上电脑后，Windows 设备管理器里出现正常的 RNDIS 网卡（不是带感叹号的 Code 28）。

**网关本身不绑定 UFI001C。** 它工作在 Windows 网卡的二层帧上，只要下游设备能提供「一个网桥化的 AP + 一条到 Windows 的以太网链路」，理论上都能用——比如支持桥接模式的旅行路由器加一个 USB 网卡。我没有在别的设备上验证过，所以这条只是设计上的说法，不是实测结论。

反过来说，**用原厂 UFI001C 做 4G 热点给手机上网，是完全正常且更简单的用法**，只是它不经过这台电脑。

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

## 这套东西是怎么来的

不是从零设计出来的。板子先被刷成了 Linux，才轮到 Windows 这一半。

**刷机那一半在另一个仓库**：[UFI001C-OpenStick-Flash-Log](https://github.com/Aakui111/UFI001C-OpenStick-Flash-Log) —— 原厂固件探明、EDL 整机备份、GPT 与 rootfs 刷写、USB gadget 从 Code 28 到能用的三个根因、板端桥接、12 条踩坑记录。

几个关键节点：

- **原厂是安卓**，热点没法桥到 USB，Windows 侧拿不到能用的网卡。整条链路断在第一步。
- **刷机不可逆**。OpenStick 重写 GPT 和引导链，唯一回滚是刷前那份 3.79 GB 整机 eMMC 镜像 + 匹配 loader。
- **RNDIS 报 Code 28**，因为 HandsomeMod 的 `gc_rndis.c` 定义了 OS 描述符却没传给 `usb_create_function`，函数级 `compatible_id` 是 8 个 NUL。必须在 `gc -e` 绑 UDC **之前**写进去。
- **改错 gadget 脚本那次**，ADB / RNDIS / USB 节点同时消失，板子彻底失联。回滚保护是 `systemd-run` 临时 timer，断电即失效——那不是兜底。

## 已知限制

- 只覆盖 Windows 那一半。刷机、gadget 修复、板端桥接都要自己做。
- 不是就地升级工具：已装旧版网关、同名服务、旧安装目录，或已有不同／不完整的 WinpkFilter 时，安装器会拒绝覆盖。
- 安装器本身**没有发布者代码签名**，Windows 会提示未知发布者。
- WinpkFilter 是全系统网络组件，Windows 没有可靠的独占引用证明，因此卸载和安装失败回滚会**保留已注册的驱动**，即使它最初由本包装入。这是为了避免误删其他软件可能共用的驱动。
- 应用日志 110 只代表私网侧已就绪，不代表手机能上公网。
- 实测在这套硬件上手机侧下行约 1 MB/s 量级，瓶颈在 UFI 的无线下行路径，不在网关流表。

## 隐私说明

本仓库源码中的网卡 GUID、测试用 MAC／DHCP XID、本机 MPW DLL 路径均已替换为合成或可移植值。安装器使用 `UFI_STANDALONE` 分支；被排除的旧控制台分支不参与构建。

## 许可证

源码采用 [MIT](LICENSE)。内嵌的第三方驱动组件除外，详见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。
