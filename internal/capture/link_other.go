//go:build !windows

package capture

func systemLink(int) (Link, bool) { return Link{}, false }
