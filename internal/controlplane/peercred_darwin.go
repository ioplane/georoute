package controlplane

import "golang.org/x/sys/unix"

const peerSupported = true

func peerMatches(fd, uid int) bool {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	return err == nil && int64(cred.Uid) == int64(uid)
}
