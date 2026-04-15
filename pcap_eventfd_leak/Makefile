include $(TOPDIR)/rules.mk

PKG_NAME:=pcap_eventfd_leak
PKG_RELEASE:=1
PKG_BUILD_PARALLEL:=1
PKG_BUILD_DIR := $(BUILD_DIR)/$(PKG_NAME)_$(PKG_RELEASE)

include $(INCLUDE_DIR)/package.mk

define Package/$(PKG_NAME)
  CATEGORY:=Network modules
  SUBMENU:=Diagnostics
  TITLE:=pcap create/close eventfd leak test
  DEPENDS:=+libpcap
endef

define Package/$(PKG_NAME)/description
 A minimal tool to verify whether repeated pcap_create() followed by
 immediate pcap_close() leaks eventfd descriptors.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/* $(PKG_BUILD_DIR)/
endef

define Build/Compile
	CFLAGS="$(TARGET_CPPFLAGS) $(TARGET_CFLAGS)" \
	$(MAKE) -C $(PKG_BUILD_DIR) \
		$(TARGET_CONFIGURE_OPTS) \
		CC="$(TARGET_CC)"
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/build/$(PKG_NAME) $(1)/usr/bin/
endef

$(eval $(call BuildPackage,$(PKG_NAME)))