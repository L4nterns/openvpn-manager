package domain

import (
	"strings"
	"testing"
)

func TestValidatePasswordStrengthMessageUsesCharWording(t *testing.T) {
	t.Parallel()

	err := ValidatePasswordStrength("short123")
	if err == nil {
		t.Fatal("expected short password validation error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "密码长度至少需要 12 位字符。") {
		t.Fatalf("unexpected short password message: %q", msg)
	}
	if strings.Contains(msg, "12 字节") {
		t.Fatalf("password error message must not contain forbidden phrasing %q: %q", "12 字节", msg)
	}

	if err := ValidatePasswordStrength("ValidPass123"); err != nil {
		t.Fatalf("expected 12-char password to pass validation, got %v", err)
	}
}
