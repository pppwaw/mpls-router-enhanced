# SPDX-License-Identifier: GPL-2.0-only
.PHONY: all
all:
	$(MAKE) -C "$(KERNELDIR)" M="$(CURDIR)" modules
	@awk 'NR == FNR { if ($$3 == "net/mpls/mpls_router") expected[$$2] = $$1 FS $$4; next } \
		{ if (expected[$$2] != $$1 FS $$4) bad = 1; delete expected[$$2]; seen++ } \
		END { if (bad || !seen || length(expected)) { print "mpls_router export mismatch"; exit 1 } }' \
		"$(KERNELDIR)/Module.symvers" Module.symvers
