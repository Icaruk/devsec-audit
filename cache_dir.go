package main

import "os"

// userCacheDir returns the OS cache dir (%LOCALAPPDATA% on Windows), or ""
// when the OS refuses; callers then fall back to Wails' default location.
func userCacheDir() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return dir
}
