//go:build !windows || cli || !production

package console

// Hide does nothing where there is no console to hide (non-Windows, CLI-only
// builds, and dev builds that keep the console for logs).
func Hide() {}
