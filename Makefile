export DEBUG = 0

# Rootless packages only exist on iOS 15 and above, and those devices are
# 64-bit only â€?building legacy architectures into a rootless package produces
# a .deb that dpkg refuses to install on modern jailbreaks.
ifeq ($(THEOS_PACKAGE_SCHEME),rootless)
export TARGET = iphone:clang:latest:15.0
export ARCHS = arm64 arm64e
else
export TARGET = iphone:clang:latest:5.0
export ARCHS = armv7 armv7s arm64 arm64e
endif

THEOS_PACKAGE_DIR_NAME = debs
PACKAGE_VERSION = $(THEOS_PACKAGE_BASE_VERSION)

include $(THEOS)/makefiles/common.mk

SUBPROJECTS += AppSyncUnified-installd
SUBPROJECTS += AppSyncUnified-FrontBoard
SUBPROJECTS += pkg-actions
SUBPROJECTS += asu_inject
SUBPROJECTS += asu_sign
SUBPROJECTS += asu_trustd

include $(THEOS_MAKE_PATH)/aggregate.mk

package::
ifndef THEOS_PACKAGE_SCHEME
	@$(_THEOS_PLATFORM_DPKG_DEB) -b -Zgzip "transitional/nodelete-net.angelxwind.appsyncunified" "$(THEOS_PACKAGE_DIR_NAME)/nodelete-net.angelxwind.appsyncunified.deb"
	@$(_THEOS_PLATFORM_DPKG_DEB) -b -Zgzip "transitional/nodelete-net.angelxwind.appsync70plus" "$(THEOS_PACKAGE_DIR_NAME)/nodelete-net.angelxwind.appsync70plus.deb"
	@$(_THEOS_PLATFORM_DPKG_DEB) -b -Zgzip "transitional/nodelete-net.angelxwind.appsync60plus" "$(THEOS_PACKAGE_DIR_NAME)/nodelete-net.angelxwind.appsync60plus.deb"
	@$(_THEOS_PLATFORM_DPKG_DEB) -b -Zgzip "transitional/nodelete-net.angelxwind.appsync50plus" "$(THEOS_PACKAGE_DIR_NAME)/nodelete-net.angelxwind.appsync50plus.deb"
endif

after-install::
	install.exec "killall backboardd; exit 0" # backboardd doesn't exist on iOS 5, but that's fine sinceâ€?FrontBoard also doesn't exist on iOS 5. ;P
