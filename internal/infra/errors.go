package infra

import "errors"

var (
	ErrReparsePoint        = errors.New("检测到符号链接或重解析点，拒绝访问")
	ErrPermissionDenied    = errors.New("权限不足，需要管理员权限")
	ErrElevationCanceled   = errors.New("已取消管理员权限授权")
	ErrServiceNotInstalled = errors.New("系统服务未安装")
	ErrMgmtAuthFailed      = errors.New("OpenVPN 管理接口口令认证失败")
	ErrMgmtOwnerMismatch   = errors.New("本地管理端口监听进程与预期 OpenVPN 主程序不匹配")
	ErrOpenVPNNotReady     = errors.New("OpenVPN 核心引擎未就绪")
	ErrFileTooLarge        = errors.New("文件超过安全大小上限")
)

type EnvironmentError struct {
	Message string
	Cause   error
}

func (e *EnvironmentError) Error() string { return e.Message }
func (e *EnvironmentError) Unwrap() error { return e.Cause }

type PKIStoreError struct {
	Message string
	Cause   error
}

func (e *PKIStoreError) Error() string { return e.Message }
func (e *PKIStoreError) Unwrap() error { return e.Cause }

type ServiceError struct {
	Message string
	Cause   error
}

func (e *ServiceError) Error() string { return e.Message }
func (e *ServiceError) Unwrap() error { return e.Cause }

type ManagementError struct {
	Message string
	Cause   error
}

func (e *ManagementError) Error() string { return e.Message }
func (e *ManagementError) Unwrap() error { return e.Cause }
