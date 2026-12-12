package main

import "strings"

// resolveStartupProxy keeps command-line proxy policy separate from discovery.
func resolveStartupProxy(value string, explicit bool, discover func() string) string {
	value = strings.TrimSpace(value)
	if explicit || value != "" {
		return value
	}
	return discover()
}
