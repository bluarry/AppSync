include $(THEOS)/makefiles/common.mk

TOOL_NAME = asu_trustd

asu_trustd_FILES = asu_trustd.c
asu_trustd_CFLAGS += -fvisibility=hidden -Wno-unused-parameter
asu_trustd_FRAMEWORKS = CoreFoundation
asu_trustd_INSTALL_PATH = /usr/bin

include $(THEOS_MAKE_PATH)/tool.mk
