//go:build windows

package clientengine

import (
	"fmt"
	"os/exec"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32Job              = windows.NewLazySystemDLL("kernel32.dll")
	procSetInformationJobObject = modKernel32Job.NewProc("SetInformationJobObject")
)

type WindowsJobObject struct {
	mu     sync.Mutex
	handle windows.Handle
}

// NewKillOnCloseJob creates a Windows Job Object configured so the kernel terminates
// all assigned child processes immediately if the parent client process dies or closes the job.
func NewKillOnCloseJob() (*WindowsJobObject, error) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, fmt.Errorf("创建 Windows Job Object 失败: %w", err)
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	r1, _, callErr := procSetInformationJobObject.Call(
		uintptr(h),
		windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if r1 == 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("配置 Windows Job Object 终止策略失败: %w", callErr)
	}
	return &WindowsJobObject{handle: h}, nil
}

func (j *WindowsJobObject) AssignPID(pid int) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return fmt.Errorf("Windows Job Object 已关闭")
	}
	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("打开子进程句柄失败 (pid=%d): %w", pid, err)
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(j.handle, proc); err != nil {
		return fmt.Errorf("绑定子进程至 Windows Job Object 失败 (pid=%d): %w", pid, err)
	}
	return nil
}

func (j *WindowsJobObject) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return nil
	}
	h := j.handle
	j.handle = 0
	return windows.CloseHandle(h)
}

type windowsManagedProcess struct {
	cmd *exec.Cmd
	job *WindowsJobObject
}

func (p *windowsManagedProcess) PID() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *windowsManagedProcess) Wait() error {
	if p.cmd == nil {
		return nil
	}
	return p.cmd.Wait()
}

func (p *windowsManagedProcess) Kill() error {
	var firstErr error
	if p.cmd != nil && p.cmd.Process != nil {
		if err := p.cmd.Process.Kill(); err != nil {
			firstErr = err
		}
	}
	if p.job != nil {
		if err := p.job.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *windowsManagedProcess) Close() error {
	if p.job != nil {
		return p.job.Close()
	}
	return nil
}
