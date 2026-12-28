//go:build !linux && !darwin

package controlplane

const peerSupported = false

func peerMatches(int, int) bool { return false }
