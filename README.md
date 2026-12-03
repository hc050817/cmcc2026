# luci-app-ytproxy 编译为 APK（OpenWrt SNAPSHOT / qualcommax-ipq60xx）

本仓库包含 `luci-app-ytproxy` 的 OpenWrt 包源码（从原始 `.ipk` 中提取重建），
以及一个 GitHub Actions workflow，用于产出适配以下固件的 `.apk` 安装包：

- 固件：Kart 25.12 SNAPSHOT（LuCI main 分支，内核 6.12.x）
- 设备：Linksys MR6000 v2（目标平台 `qualcommax/ipq60xx`，架构 `aarch64_cortex-a53`）
- 包类型：`Architecture: all`（纯脚本包，无二进制，无内核模块）

## 目录结构

```
ytproxy-build/
├── .github/workflows/build-apk.yml   # GitHub Actions 编译流程
└── luci-app-ytproxy/                 # OpenWrt 包源码
    ├── Makefile                      # 包定义（LUCI_DEPENDS 等）
    ├── luasrc/controller/ytproxy.lua # LuCI 控制器
    ├── luasrc/view/ytproxy/main.htm  # LuCI 页面模板
    └── root/                         # 安装到设备的文件
        ├── data/ytproxy/             # 脚本与配置
        └── etc/init.d/ytproxy        # 服务脚本
```

## 使用步骤

1. 在 GitHub 上新建一个**公开**仓库（Actions 完全免费不限时）。
2. 把整个 `ytproxy-build` 目录的内容推上去（根目录必须包含
   `.github/workflows/` 和 `luci-app-ytproxy/`）。
3. 打开仓库 → Actions → 「Build luci-app-ytproxy (.apk)」→ Run workflow。
4. 首次编译约 20~40 分钟（要拉 SDK 并编译依赖 python3-light/curl/nftables）。
5. 跑完后在该次运行页面底部的 Artifacts 下载 `luci-app-ytproxy-apk`。

## 安装到路由器

```sh
# 先把 apk 上传到路由器（scp / WinsCP 均可），然后：
apk add --allow-untrusted /tmp/luci-app-ytproxy_*.apk
```

`--allow-untrusted` 是因为自编译包没有用官方密钥签名，属正常现象。

依赖 `luci-base`、`luci-compat`、`curl`、`nftables`、`python3-light` 由固件
自带仓库提供；若提示缺依赖，说明该固件未带对应组件，需先从固件源安装。

## 注意事项

- 每次修改源码后 push 即自动触发重新编译。
- 如固件作者更新内核或 LuCI 分支变化导致页面异常，优先确认
  `luci-compat` 是否仍可用。
- 私有仓库使用本流程则消耗 Actions 分钟数（约每次 20~40 分钟），
  公开仓库不消耗。
