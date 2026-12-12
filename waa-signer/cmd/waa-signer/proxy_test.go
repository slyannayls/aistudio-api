package main

import "testing"

func TestExplicitDirectSkipsDiscovery(t *testing.T) {
	for _, value := range []string{"", "  "} {
		calls := 0
		got := resolveStartupProxy(value, true, func() string { calls++; return "http://127.0.0.1:10809" })
		if got != "" || calls != 0 {
			t.Fatalf("explicit direct selected proxy %q, discovery calls=%d", got, calls)
		}
	}
}

func TestProxyDiscoveryOnlyWhenUnspecified(t *testing.T) {
	calls := 0
	discover := func() string { calls++; return "http://fixture-proxy:1234" }
	if got := resolveStartupProxy("", false, discover); got != "http://fixture-proxy:1234" || calls != 1 {
		t.Fatalf("unspecified proxy discovery got=%q calls=%d", got, calls)
	}
	if got := resolveStartupProxy(" http://explicit-proxy:5678 ", true, discover); got != "http://explicit-proxy:5678" || calls != 1 {
		t.Fatalf("explicit proxy not preserved got=%q calls=%d", got, calls)
	}
}
