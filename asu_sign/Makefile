include $(THEOS)/makefiles/common.mk

TOOL_NAME = asu_signd

asu_signd_FILES = asu_sign.c
asu_signd_CFLAGS += -fvisibility=hidden -Wno-unused-parameter
asu_signd_FRAMEWORKS = CoreFoundation
asu_signd_INSTALL_PATH = /usr/bin

include $(THEOS_MAKE_PATH)/tool.mk
