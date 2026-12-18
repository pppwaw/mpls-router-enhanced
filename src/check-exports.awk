# SPDX-License-Identifier: GPL-2.0-only
# Ignore module paths. A replacement must provide exactly the native exports.
function fail(message) {
	print "mpls_router: " message > "/dev/stderr"
	bad = 1
}

FILENAME == ARGV[1] {
	if ($3 == "net/mpls/mpls_router") {
		if ($2 in expected)
			fail("duplicate kernel export " $2)
		expected[$2] = $1 FS $4 FS $5
		found = 1
	}
	next
}

{
	actual = $1 FS $4 FS $5
	if (!($2 in expected))
		fail("unexpected export " $2)
	else if (expected[$2] != actual)
		fail($2 " expected " expected[$2] ", got " actual)
	delete expected[$2]
}

END {
	if (!found)
		fail("no native router exports in " ARGV[1])
	for (name in expected)
		fail("missing export " name)
	if (bad)
		exit 1
}
