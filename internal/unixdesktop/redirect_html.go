package unixdesktop

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/url"
	"strings"
)

// BuildAuthRedirectHTML renders a minimal local HTML trampoline that redirects a browser
// window to a loopback one-time handshake URL without exposing the bootstrap token in argv.
func BuildAuthRedirectHTML(targetURL, pageTitle, bodyText string) ([]byte, error) {
	if strings.ContainsAny(targetURL, "\r\n") {
		return nil, errors.New("本地认证跳转地址包含非法控制字符")
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.Scheme != "http" || u.Host == "" {
		return nil, errors.New("本地认证跳转地址格式无效")
	}
	jsURL, err := json.Marshal(targetURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(pageTitle) == "" {
		pageTitle = "正在连接本地界面..."
	}
	if strings.TrimSpace(bodyText) == "" {
		bodyText = "正在打开本地安全管理界面..."
	}
	doc := fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="referrer" content="no-referrer">
  <meta http-equiv="refresh" content="0;url=%s">
  <title>%s</title>
</head>
<body>
  <p>%s</p>
  <script>window.location.replace(%s);</script>
</body>
</html>
`, html.EscapeString(targetURL), html.EscapeString(pageTitle), html.EscapeString(bodyText), string(jsURL))
	return []byte(doc), nil
}
