> ⚠️ **警告**: 在 macOS Sonoma（最高至14.4版本）中，Apple 对 AirPort 和相关命令行工具做了一些更改。具体而言，之前用于管理 AirPort 无线连接的命令行界面在新版系统中已不再直接可用。
> 
# Aircrack-ng GUI for macOS

## 简介

`aircrack-ng_gui_macos` 是一个用于 macOS 的 Wi-Fi 密码暴力破解器。本工具基于著名的 [Aircrack-ng](https://www.aircrack-ng.org/) 套件，并提供了一个图形用户界面（GUI）以简化操作。

## 功能

- 支持多种加密标准（WEP, WPA, WPA2）
- 用户友好的图形界面

## 安装

mac用户可直接下载[主程序压缩包](main.zip)
解压后直接打开即可


## 使用方法

### 从源码运行

监听按钮会自动控制 macOS 自带的 Wireless Diagnostics → Sniffer。首次使用前，请在“系统设置 → 隐私与安全性 → 辅助功能”中允许你运行 Python 的终端或应用控制 Wireless Diagnostics。

```bash
cd /Users/youzi/Documents/mycode/aircrack-ng_gui_macos
python3 main.py
```

选择信道并点击“开始监听”。抓包文件保存在 `/var/tmp`，可用 Wireshark 或 aircrack-ng 打开。

点击“开始监听”后程序会自动打开 Sniffer 并点击 Start；点击“停止监听”后点击 Stop。系统抓包文件会写入 `/var/tmp`。监听期间内置 Wi‑Fi 通常会断开当前网络。

请只捕获和分析你拥有或已获得明确授权的网络。

## 截图

![应用截图](screenshots/app.png)

## 许可

本项目基于 GPLV3 许可证。详情请查看 [LICENSE](LICENSE) 文件。
