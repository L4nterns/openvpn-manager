package domain

import "errors"

var (
	ErrInputTooLarge      = errors.New("输入超过允许的最大字节数")
	ErrInvalidCredentials = errors.New("凭据文件格式无效")
	ErrInvalidUsername    = errors.New("用户名格式无效")
	ErrInvalidPassword    = errors.New("密码格式无效")
	ErrInvalidHash        = errors.New("密码哈希格式无效")
	ErrInvalidCSV         = errors.New("users.csv 格式无效")
	ErrOverlayNotFound    = errors.New("可执行文件未包含内嵌客户端配置载荷")
	ErrOverlayCorrupt     = errors.New("内嵌客户端配置载荷已损坏或校验失败")
)

// ValidationError reports a domain field validation failure.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	return e.Message
}

func newValidationError(field, message string) error {
	return &ValidationError{Field: field, Message: message}
}

// ConfigDriftError indicates an unparseable or drifted server.ovpn configuration.
type ConfigDriftError struct {
	Message string
}

func (e *ConfigDriftError) Error() string {
	return e.Message
}

func newConfigDriftError(message string) error {
	return &ConfigDriftError{Message: message}
}

// AccountStoreError indicates structural or semantic corruption in users.csv.
type AccountStoreError struct {
	Message string
}

func (e *AccountStoreError) Error() string {
	return e.Message
}

func newAccountStoreError(message string) error {
	return &AccountStoreError{Message: message}
}

// PKIError indicates invalid inline certificate or static key PEM data.
type PKIError struct {
	Message string
}

func (e *PKIError) Error() string {
	return e.Message
}

func newPKIError(message string) error {
	return &PKIError{Message: message}
}

// OverlayError wraps client executable overlay encoding or decoding errors.
type OverlayError struct {
	Message string
	Cause   error
}

func (e *OverlayError) Error() string {
	return e.Message
}

func (e *OverlayError) Unwrap() error {
	return e.Cause
}
