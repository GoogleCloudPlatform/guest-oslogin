# SELINUX POLICY
MOD_BASE = oslogin
SELINUX_MODULE_SRC = $(MOD_BASE).te
SELINUX_MOD_FILE = $(MOD_BASE).mod
SELINUX_FC_FILE = $(MOD_BASE).fc
SELINUX_MODULE = $(MOD_BASE).pp

# Pin the SELinux module policy version to 22 on EL10 so oslogin.pp remains
# loadable on RHEL 10.0 (libsepol max version 22) when built on RHEL 10.1+.
ifeq ($(shell rpm --eval '%{?rhel}' 2>/dev/null),10)
SELINUX_POLICY_VERSION ?= 22
endif
CHECKMODULE_FLAGS = -M -m $(if $(SELINUX_POLICY_VERSION),-c $(SELINUX_POLICY_VERSION))

all: $(SELINUX_MODULE)

$(SELINUX_MOD_FILE): $(SELINUX_MODULE_SRC)
	checkmodule $(CHECKMODULE_FLAGS) -o $(SELINUX_MOD_FILE) $(SELINUX_MODULE_SRC)

$(SELINUX_MODULE): $(SELINUX_MOD_FILE)
	semodule_package -o $(SELINUX_MODULE) -m  $(SELINUX_MOD_FILE) -f $(SELINUX_FC_FILE)

clean:
	rm -f $(SELINUX_MODULE) $(SELINUX_MOD_FILE)
