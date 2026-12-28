package controlplane

import "golang.org/x/sys/unix"

const peerSupported = true

func peerMatches(fd, uid int) bool {
	cred, err := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	return err == nil && int64(cred.Uid) == int64(uid)
}
