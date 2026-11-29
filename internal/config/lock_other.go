//go:build !unix

package config

import "sync"

// Non-Unix builds are only used for development; an in-process mutex is
// enough there.
var devLock sync.Mutex

func lockFile(string) (func(), error) {
	devLock.Lock()
	return devLock.Unlock, nil
}
