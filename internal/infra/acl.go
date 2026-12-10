package infra

// ACLManager applies least-privilege filesystem permissions for OpenVPN server assets.
type ACLManager interface {
	LockPrivateDir(dir string) error
	LockPrivateFile(file string) error
	LockDataRootDir(dir string) error
	GrantServiceDirTraverse(dir string) error
	GrantServiceRead(file string) error
	GrantServiceExec(file string) error
	GrantServiceRWDir(dir string) error
	EnsureLogDirAccess(dir string) error
	RestrictServiceRWFile(file string) error
	RestrictRuntimeDir(dir string) error
	RestrictRuntimeFile(file string) error
}

// NoopACLManager is a test helper that records calls without mutating OS ACLs.
type NoopACLManager struct {
	Calls []string
}

func (n *NoopACLManager) record(op, path string) error {
	n.Calls = append(n.Calls, op+":"+path)
	return nil
}

func (n *NoopACLManager) LockPrivateDir(dir string) error   { return n.record("LockPrivateDir", dir) }
func (n *NoopACLManager) LockPrivateFile(file string) error { return n.record("LockPrivateFile", file) }
func (n *NoopACLManager) LockDataRootDir(dir string) error  { return n.record("LockDataRootDir", dir) }
func (n *NoopACLManager) GrantServiceDirTraverse(dir string) error {
	return n.record("GrantServiceDirTraverse", dir)
}
func (n *NoopACLManager) GrantServiceRead(file string) error {
	return n.record("GrantServiceRead", file)
}
func (n *NoopACLManager) GrantServiceExec(file string) error {
	return n.record("GrantServiceExec", file)
}
func (n *NoopACLManager) GrantServiceRWDir(dir string) error {
	return n.record("GrantServiceRWDir", dir)
}
func (n *NoopACLManager) EnsureLogDirAccess(dir string) error {
	return n.record("EnsureLogDirAccess", dir)
}
func (n *NoopACLManager) RestrictServiceRWFile(file string) error {
	return n.record("RestrictServiceRWFile", file)
}
func (n *NoopACLManager) RestrictRuntimeDir(dir string) error {
	return n.record("RestrictRuntimeDir", dir)
}
func (n *NoopACLManager) RestrictRuntimeFile(file string) error {
	return n.record("RestrictRuntimeFile", file)
}
