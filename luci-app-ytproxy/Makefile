include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-ytproxy
PKG_VERSION:=1.3.0
PKG_RELEASE:=1

LUCI_TITLE:=加速隧道控制台（LuCI 插件）
LUCI_DESCRIPTION:=在「服务 → 加速隧道」里用按钮启停加速隧道，查看状态、出口 IP 与日志，并直接编辑节点/账号/密码。隧道本身由 /data/ytproxy/ytctl.sh 编排。
LUCI_DEPENDS:=+luci-base +luci-compat +curl +nftables +python3-light
LUCI_PKGARCH:=all

PKG_MAINTAINER:=YG
PKG_LICENSE:=MIT

include $(TOPDIR)/feeds/luci/luci.mk

# call BuildPackage - OpenWrt buildroot signature
