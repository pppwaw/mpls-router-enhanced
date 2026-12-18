# SPDX-License-Identifier: GPL-2.0-only
.PHONY: all
all:
	$(MAKE) -C "$(KERNELDIR)" M="$(CURDIR)" modules
	@awk -f check-exports.awk "$(KERNELDIR)/Module.symvers" Module.symvers
