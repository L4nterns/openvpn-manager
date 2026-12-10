package infra

import "strings"

const (
	PKILockFileName      = ".pki.lock"
	SessionsLockFileName = ".sessions.lock"
)

// AcquirePKILock acquires a cross-process exclusive file lock at dataDir/.pki.lock
// using the system ACL manager to tighten permissions on the lock file.
func AcquirePKILock(dataDir string) (release func(), err error) {
	return AcquirePKILockWithACL(dataDir, NewSystemACLManager())
}

// AcquirePKILockWithACL acquires a cross-process exclusive file lock at dataDir/.pki.lock
// and tightens permissions with acl.LockPrivateFile (defaulting to NewSystemACLManager when nil).
func AcquirePKILockWithACL(dataDir string, acl ACLManager) (release func(), err error) {
	return acquireDataFileLock(dataDir, PKILockFileName, "PKI 互斥锁", acl)
}

func acquireDataFileLock(dataDir, lockFileName, label string, acl ACLManager) (release func(), err error) {
	trimmed := strings.TrimSpace(dataDir)
	if trimmed == "" {
		return nil, &EnvironmentError{Message: label + "目录不能为空。"}
	}
	resolvedDir, err := EnsureManagedServerDir(trimmed)
	if err != nil {
		return nil, err
	}
	if acl == nil {
		acl = NewSystemACLManager()
	}
	return acquireDataFileLockPlatform(resolvedDir, lockFileName, label, acl)
}
