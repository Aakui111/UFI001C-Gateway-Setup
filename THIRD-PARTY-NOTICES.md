# 第三方组件声明

## 适用范围

本文件**不属于** MIT 许可证的一部分。仓库根目录的 `LICENSE`（MIT）仅覆盖 `source/` 下的源码。

## WinpkFilter 3.4.0.1

仓库根目录的 `UFI001C-Gateway-Setup-x64.exe` 内嵌以下第三方组件：

| 文件 | 说明 |
|---|---|
| `ndisapi.dll` | x86 用户态 API 库，SHA-256 `392fee3c79ba251ed3e9fdd0a0b06bbd9421bf51f97e185a8854ee03714c05e2` |
| `ndisrd.sys` | x64 内核驱动，SHA-256 `459a5aeb3f64ae9282704af25b5e7885bcf0e4d85eb5176da307abbdec5536fb` |
| `ndisrd.cat` | 驱动目录签名，SHA-256 `73d4042290f13a6bc2f92e543c3a88fa9ce44860bfa4bee7c35f9127be54b97e` |
| `ndisrd_lwf.inf` | 驱动安装信息，SHA-256 `c118b3159b28b286dcbc97c31bd7ed96a8ea468f16e852f0c8b5fc1c0a366256` |

这些组件是 **WinpkFilter**（原厂 ntkernel.com）的商业产品。其著作权归原作者所有，**不受本仓库 MIT 授权覆盖**。

## 再分发依据与其局限

本仓库提供该 EXE 的依据，是项目所有者对原厂许可的**转述**，**没有随附正式的书面授权文件**。

因此：

- **下载或使用该 EXE 前，请自行向原厂确认你的使用与再分发权利。**
- 如果你不能确认授权，请只使用 `source/` 下的源码，不要下载该 EXE。
- 从源码重建时，`ndisapi.dll` 与驱动目录需要你自行合法取得；`build_setup.py` 只校验哈希，不提供这些文件。

## 安装器代码签名

本项目安装器**没有**发布者代码签名。内嵌的 `ndisapi.dll` 也没有内嵌签名，其完整性通过固定 SHA-256 校验。`ndisrd.sys` 与 `ndisrd.cat` 在目标机按 Windows 离线信任链检查。

## 相关项目

刷机那边的完整历程（板子从原厂安卓刷成 OpenStick Debian）：[UFI001C-OpenStick-Flash-Log](https://github.com/Aakui111/UFI001C-OpenStick-Flash-Log)
