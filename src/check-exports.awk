# SPDX-License-Identifier: GPL-2.0-only
# Both ends use a private ABI. Its CRCs can differ from the native router.
# Check the symbol set, licensing and namespaces against the target kernel.
function fail(message) {
	print "mpls_router: " message > "/dev/stderr"
	bad = 1
}

FILENAME == ARGV[1] {
	if ($3 == "net/mpls/mpls_router") {
		name = "mplse_v1_" $2
		if (name in expected)
			fail("duplicate kernel export " $2)
		expected[name] = $4 FS $5
		found++
	}
	next
}

{
	if ($3 !~ /(^|\/)mpls_router$/)
		fail("wrong provider for " $2 ": " $3)
	actual = $4 FS $5
	if (!($2 in expected))
		fail("unexpected export " $2)
	else if (expected[$2] != actual)
		fail($2 " expected " expected[$2] ", got " actual)
	delete expected[$2]
}

END {
	if (found != 6)
		fail("expected 6 native router exports in " ARGV[1] ", found " (found + 0))
	for (name in expected)
		fail("missing export " name)
	if (bad)
		exit 1
}
