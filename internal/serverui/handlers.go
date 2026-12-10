package serverui

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"ovpn-manager/internal/domain"
)

func (s *Server) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/handshake", s.handleHandshake)
	mux.HandleFunc("GET /assets/", s.handleAsset)
	mux.HandleFunc("GET /", s.handleIndex)

	mux.HandleFunc("GET /api/dashboard", s.requireAuth(s.handleGetDashboard))

	mux.HandleFunc("POST /api/service/start", s.requireAuth(s.handleStartService))
	mux.HandleFunc("POST /api/service/restart", s.requireAuth(s.handleRestartService))
	mux.HandleFunc("POST /api/service/stop", s.requireAuth(s.handleStopService))
	mux.HandleFunc("POST /api/service/autostart", s.requireAuth(s.handleSetServiceAutoStart))
	mux.HandleFunc("POST /api/service/uninstall", s.requireAuth(s.handleUninstallServer))
	mux.HandleFunc("POST /api/system/elevate", s.requireAuth(s.handleElevateSelf))

	mux.HandleFunc("GET /api/accounts", s.requireAuth(s.handleListAccounts))
	mux.HandleFunc("POST /api/accounts", s.requireAuth(s.handleCreateAccount))
	mux.HandleFunc("PUT /api/accounts/{username}", s.requireAuth(s.handleUpdateAccount))
	mux.HandleFunc("POST /api/accounts/{username}/enabled", s.requireAuth(s.handleSetAccountEnabled))
	mux.HandleFunc("DELETE /api/accounts/{username}", s.requireAuth(s.handleDeleteAccount))

	mux.HandleFunc("POST /api/utils/generate-password", s.requireAuth(s.handleGeneratePassword))

	mux.HandleFunc("POST /api/pki/init", s.requireAuth(s.handleInitPKI))
	mux.HandleFunc("POST /api/pki/renew", s.requireAuth(s.handleRenewServerCert))

	mux.HandleFunc("POST /api/network/check-conflicts", s.requireAuth(s.handleCheckSubnetConflicts))
	mux.HandleFunc("POST /api/network/apply", s.requireAuth(s.handleApplyNetwork))
	mux.HandleFunc("POST /api/network/firewall-commands", s.requireAuth(s.handleFirewallCommands))

	mux.HandleFunc("PUT /api/settings", s.requireAuth(s.handleSaveSettings))
	mux.HandleFunc("POST /api/distribution/export", s.requireAuth(s.handleExportArtifact))
	mux.HandleFunc("GET /api/distribution/download/{id}", s.requireAuth(s.handleDownloadArtifact))

	mux.HandleFunc("POST /api/backup/export", s.requireAuth(s.handleExportBackup))
	mux.HandleFunc("GET /api/backup/download/{id}", s.requireAuth(s.handleDownloadBackup))
	mux.HandleFunc("POST /api/backup/import", s.requireAuth(s.handleImportBackup))

	mux.HandleFunc("GET /api/sessions", s.requireAuth(s.handleListSessions))
	mux.HandleFunc("POST /api/sessions/disconnect", s.requireAuth(s.handleDisconnectSession))
	mux.HandleFunc("GET /api/logs/server", s.requireAuth(s.handleGetServerLogs))
	mux.HandleFunc("GET /api/logs/operations", s.requireAuth(s.handleGetOperationLogs))
}

func writeBackendError(w http.ResponseWriter, err error) {
	var valErr *domain.ValidationError
	if errors.As(err, &valErr) {
		writeJSONError(w, http.StatusBadRequest, "validation_error", valErr.Message, valErr.Field)
		return
	}
	var pkiErr *domain.PKIError
	if errors.As(err, &pkiErr) {
		writeJSONError(w, http.StatusBadRequest, "pki_error", pkiErr.Message, "")
		return
	}
	var driftErr *domain.ConfigDriftError
	if errors.As(err, &driftErr) {
		writeJSONError(w, http.StatusBadRequest, "config_drift", driftErr.Message, "")
		return
	}
	var storeErr *domain.AccountStoreError
	if errors.As(err, &storeErr) {
		writeJSONError(w, http.StatusBadRequest, "account_store_error", storeErr.Message, "")
		return
	}
	switch {
	case errors.Is(err, ErrNotFound):
		writeJSONError(w, http.StatusNotFound, "not_found", err.Error(), "")
	case errors.Is(err, ErrConflict):
		writeJSONError(w, http.StatusConflict, "conflict", err.Error(), "")
	case errors.Is(err, ErrPrecondition):
		writeJSONError(w, http.StatusPreconditionFailed, "precondition_failed", err.Error(), "")
	case errors.Is(err, ErrPrivilegeNeeded):
		writeJSONError(w, http.StatusForbidden, "privilege_required", err.Error(), "")
	case errors.Is(err, ErrArtifactMissing):
		writeJSONError(w, http.StatusNotImplemented, "artifact_missing", err.Error(), "")
	case errors.Is(err, ErrUnsupported):
		writeJSONError(w, http.StatusNotImplemented, "unsupported", err.Error(), "")
	default:
		writeJSONError(w, http.StatusInternalServerError, "internal_error", err.Error(), "")
	}
}

func (s *Server) handleGetDashboard(w http.ResponseWriter, r *http.Request) {
	snap, err := s.backend.GetDashboard(r.Context())
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleStartService(w http.ResponseWriter, r *http.Request) {
	res, err := s.backend.StartService(r.Context())
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRestartService(w http.ResponseWriter, r *http.Request) {
	res, err := s.backend.RestartService(r.Context())
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleStopService(w http.ResponseWriter, r *http.Request) {
	res, err := s.backend.StopService(r.Context())
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSetServiceAutoStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	res, err := s.backend.SetServiceAutoStart(r.Context(), body.Enabled)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleUninstallServer(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PurgeToken           string `json:"purge_token"`
		BackupSavedConfirmed bool   `json:"backup_saved_confirmed"`
	}
	if err := decodeOptionalJSONBody(w, r, &body); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	snap, err := s.backend.GetDashboard(r.Context())
	if err != nil {
		writeBackendError(w, err)
		return
	}
	var expectedFingerprint string
	if snap.HasBackupableData {
		fp, needsConfirm, ok := s.consumePurgeToken(body.PurgeToken, body.BackupSavedConfirmed)
		if !ok {
			if needsConfirm {
				writeJSONError(w, http.StatusPreconditionFailed, "backup_confirm_required", "请先勾选确认浏览器下载的备份文件已完整保存至本地磁盘，再执行彻底清空。", "")
				return
			}
			writeJSONError(w, http.StatusPreconditionFailed, "precondition_failed", "彻底清空数据前必须先在当前弹窗内导出并保存一份最新备份。", "")
			return
		}
		expectedFingerprint = fp
	}
	res, err := s.backend.UninstallServer(r.Context(), expectedFingerprint)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	if s.onUninstallPurge != nil {
		s.onUninstallPurge()
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleElevateSelf(w http.ResponseWriter, r *http.Request) {
	if err := s.backend.ElevateSelf(r.Context()); err != nil {
		writeBackendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "relaunching": true, "message": "已发起管理员权限重启请求"})
	if s.onRequestExit != nil {
		onExit := s.onRequestExit
		go func() {
			time.Sleep(80 * time.Millisecond)
			onExit()
		}()
	}
}

func (s *Server) handleListAccounts(w http.ResponseWriter, r *http.Request) {
	list, err := s.backend.ListAccounts(r.Context())
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if list == nil {
		list = []AccountView{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"accounts": list})
}

func (s *Server) handleCreateAccount(w http.ResponseWriter, r *http.Request) {
	var req CreateAccountRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	res, err := s.backend.CreateAccount(r.Context(), req)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleUpdateAccount(w http.ResponseWriter, r *http.Request) {
	var req UpdateAccountRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	req.Username = r.PathValue("username")
	res, err := s.backend.UpdateAccount(r.Context(), req)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleSetAccountEnabled(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	res, err := s.backend.SetAccountEnabled(r.Context(), r.PathValue("username"), body.Enabled)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request) {
	res, err := s.backend.DeleteAccount(r.Context(), r.PathValue("username"))
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGeneratePassword(w http.ResponseWriter, _ *http.Request) {
	pw, err := domain.GenerateStrongPassword(domain.DefaultPasswordLen)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"password": pw})
}

func (s *Server) handleInitPKI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Overwrite bool `json:"overwrite"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	res, err := s.backend.InitPKI(r.Context(), body.Overwrite)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRenewServerCert(w http.ResponseWriter, r *http.Request) {
	res, err := s.backend.RenewServerCert(r.Context())
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleCheckSubnetConflicts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		VPNNetwork string `json:"vpn_network"`
	}
	if err := decodeJSONBody(w, r, &body); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	conflicts, err := s.backend.CheckSubnetConflicts(r.Context(), body.VPNNetwork)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if conflicts == nil {
		conflicts = []domain.SubnetConflict{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"conflicts": conflicts})
}

func (s *Server) handleApplyNetwork(w http.ResponseWriter, r *http.Request) {
	var req ApplyNetworkRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	res, err := s.backend.ApplyNetworkConfig(r.Context(), req)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleFirewallCommands(w http.ResponseWriter, r *http.Request) {
	var cfg domain.ServerNetworkConfig
	if err := decodeJSONBody(w, r, &cfg); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	cmds, err := s.backend.GetFirewallCommands(r.Context(), cfg)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cmds)
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	var settings domain.AppSettings
	if err := decodeJSONBody(w, r, &settings); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	saved, err := s.backend.SaveAppSettings(r.Context(), settings)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	writeJSON(w, http.StatusOK, saved)
}

func (s *Server) handleExportArtifact(w http.ResponseWriter, r *http.Request) {
	var req ExportArtifactRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	artifact, err := s.backend.ExportArtifact(r.Context(), req)
	if err != nil {
		writeBackendError(w, err)
		return
	}

	if saveFn := s.getSaveFileFunc(); saveFn != nil {
		// Clear the per-request HTTP write deadline while waiting for human interaction in the native Save dialog.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		// Exported client bundles and .ovpn profiles embed the CA certificate and tls-crypt static key,
		// so save them with sensitive=true (owner/admin-only protected DACL on Windows).
		savedPath, canceled, saveErr := saveFn(artifact.Filename, artifact.Data, true)
		if saveErr != nil {
			writeJSONError(w, http.StatusInternalServerError, "save_failed", fmt.Sprintf("保存文件失败：%v", saveErr), "")
			return
		}
		if canceled {
			writeJSON(w, http.StatusOK, map[string]any{
				"canceled": true,
				"filename": artifact.Filename,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"filename":   artifact.Filename,
			"size":       len(artifact.Data),
			"saved_path": savedPath,
		})
		return
	}

	dlID, err := s.storePendingDownload(artifact)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "download_store_failed", err.Error(), "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"filename":     artifact.Filename,
		"size":         len(artifact.Data),
		"download_url": "/api/distribution/download/" + dlID,
	})
}

func sanitizeDownloadFilename(name string) string {
	var b strings.Builder
	for _, r := range name {
		if r < 0x20 || r == '"' || r == '\\' || r == '/' || r == ':' {
			continue
		}
		b.WriteRune(r)
	}
	res := strings.TrimSpace(b.String())
	if res == "" {
		return "artifact.bin"
	}
	return res
}

func asciiFallbackFilename(safeName string) string {
	var ext string
	stem := safeName
	if dot := strings.LastIndexByte(safeName, '.'); dot > 0 && dot < len(safeName)-1 {
		candExt := safeName[dot:]
		asciiExt := true
		for i := 0; i < len(candExt); i++ {
			c := candExt[i]
			if c < 0x21 || c > 0x7e || c == '"' || c == '\\' || c == '/' || c == ';' {
				asciiExt = false
				break
			}
		}
		if asciiExt {
			ext = candExt
			stem = safeName[:dot]
		}
	}

	var b strings.Builder
	prevSep := false
	for _, r := range stem {
		if r >= 0x21 && r <= 0x7e && r != '"' && r != '\\' && r != '/' && r != ':' && r != ';' {
			if r == '-' || r == '_' {
				if prevSep || b.Len() == 0 {
					continue
				}
				prevSep = true
			} else {
				prevSep = false
			}
			b.WriteRune(r)
		} else if !prevSep && b.Len() > 0 {
			b.WriteByte('-')
			prevSep = true
		}
	}
	cleaned := strings.Trim(b.String(), "-_.")
	if cleaned == "" {
		cleaned = "client"
	}
	return cleaned + ext
}

func (s *Server) handleDownloadArtifact(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 GET 请求。", "")
		return
	}
	art, ok := s.popPendingDownload(r.PathValue("id"))
	if !ok {
		writeJSONError(w, http.StatusNotFound, "download_expired", "下载链接已失效或已使用，请重新导出", "")
		return
	}
	ct := art.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	safeName := sanitizeDownloadFilename(art.Filename)
	asciiName := asciiFallbackFilename(safeName)
	encoded := url.PathEscape(safeName)
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, asciiName, encoded))
	w.Header().Set("Content-Length", strconv.Itoa(len(art.Data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(art.Data)
}

func (s *Server) handleExportBackup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ForPurge bool `json:"for_purge"`
	}
	if err := decodeOptionalJSONBody(w, r, &body); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	genBefore := s.currentMutationGen()
	artifact, err := s.backend.ExportBackup(r.Context())
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if saveFn := s.getSaveFileFunc(); saveFn != nil {
		// Clear the per-request HTTP write deadline while waiting for human interaction in the native Save dialog.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		savedPath, canceled, saveErr := saveFn(artifact.Filename, artifact.Data, true)
		if saveErr != nil {
			if body.ForPurge {
				s.invalidatePurgeToken()
			}
			writeJSONError(w, http.StatusInternalServerError, "save_failed", fmt.Sprintf("保存备份文件失败：%v", saveErr), "")
			return
		}
		if canceled {
			if body.ForPurge {
				s.invalidatePurgeToken()
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"canceled": true,
				"filename": artifact.Filename,
			})
			return
		}
		resp := map[string]any{
			"canceled":   false,
			"filename":   artifact.Filename,
			"size_bytes": len(artifact.Data),
			"saved_path": savedPath,
		}
		if body.ForPurge {
			tok, fresh, tokErr := s.issuePurgeTokenIfUnchanged(genBefore, true, false, artifact.DataFingerprint)
			if tokErr != nil {
				writeJSONError(w, http.StatusInternalServerError, "purge_token_failed", tokErr.Error(), "")
				return
			}
			if !fresh {
				writeJSONError(w, http.StatusConflict, "backup_stale", "导出备份期间服务端数据已发生变更，当前备份非最新快照，请重新导出备份后再执行彻底清空。", "")
				return
			}
			resp["purge_token"] = tok
			resp["needs_save_confirm"] = false
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}

	var purgeTok string
	if body.ForPurge {
		tok, fresh, tokErr := s.issuePurgeTokenIfUnchanged(genBefore, false, true, artifact.DataFingerprint)
		if tokErr != nil {
			writeJSONError(w, http.StatusInternalServerError, "purge_token_failed", tokErr.Error(), "")
			return
		}
		if !fresh {
			writeJSONError(w, http.StatusConflict, "backup_stale", "导出备份期间服务端数据已发生变更，当前备份非最新快照，请重新导出备份后再执行彻底清空。", "")
			return
		}
		purgeTok = tok
	}
	dlID, err := s.storePendingBackupDownload(artifact, purgeTok)
	if err != nil {
		if body.ForPurge {
			s.invalidatePurgeToken()
		}
		writeJSONError(w, http.StatusInternalServerError, "download_store_failed", err.Error(), "")
		return
	}
	sum := sha256.Sum256(artifact.Data)
	resp := map[string]any{
		"filename":      artifact.Filename,
		"size_bytes":    len(artifact.Data),
		"download_url":  "/api/backup/download/" + dlID,
		"backup_sha256": hex.EncodeToString(sum[:]),
	}
	if purgeTok != "" {
		resp["purge_token"] = purgeTok
		resp["needs_save_confirm"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 GET 请求。", "")
		return
	}
	art, purgeTok, ok := s.popPendingBackupDownload(r.PathValue("id"))
	if !ok {
		writeJSONError(w, http.StatusNotFound, "download_expired", "备份下载链接已失效或已使用，请重新导出", "")
		return
	}
	ct := art.ContentType
	if ct == "" {
		ct = "application/zip"
	}
	safeName := sanitizeDownloadFilename(art.Filename)
	asciiName := asciiFallbackFilename(safeName)
	encoded := url.PathEscape(safeName)
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, asciiName, encoded))
	w.Header().Set("Content-Length", strconv.Itoa(len(art.Data)))
	w.WriteHeader(http.StatusOK)
	n, writeErr := w.Write(art.Data)
	if writeErr == nil && n == len(art.Data) && purgeTok != "" {
		s.markPurgeTokenReady(purgeTok)
	}
}

func (s *Server) handleImportBackup(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBackupUploadBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read_failed", fmt.Sprintf("读取备份上传内容失败：%v", err), "")
		return
	}
	if len(data) == 0 {
		writeJSONError(w, http.StatusBadRequest, "validation_error", "备份文件为空。", "backup")
		return
	}
	if len(data) > maxBackupUploadBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "备份文件大小超过 16 MiB 上限。", "backup")
		return
	}
	res, err := s.backend.ImportBackup(r.Context(), data)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	s.recordDataMutation()
	if res == nil {
		res = &OperationResult{OK: true, Message: "服务端备份已导入并恢复。"}
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	sessions, err := s.backend.ListOnlineSessions(r.Context())
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if sessions == nil {
		sessions = []domain.OnlineSession{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) handleDisconnectSession(w http.ResponseWriter, r *http.Request) {
	var body DisconnectSessionRequest
	if err := decodeJSONBody(w, r, &body); err != nil {
		writeDecodeJSONError(w, err)
		return
	}
	body.CN = strings.TrimSpace(body.CN)
	body.RealAddr = strings.TrimSpace(body.RealAddr)
	if body.CN == "" && body.RealAddr == "" {
		writeJSONError(w, http.StatusBadRequest, "validation_error", "请指定需下线的账号或来源地址", "cn")
		return
	}
	if err := s.backend.DisconnectSession(r.Context(), body); err != nil {
		writeBackendError(w, err)
		return
	}
	msg := fmt.Sprintf("已向账号 %s 发送下线指令", body.CN)
	if body.RealAddr != "" {
		if body.CN != "" {
			msg = fmt.Sprintf("已向账号 %s (%s) 发送下线指令", body.CN, body.RealAddr)
		} else {
			msg = fmt.Sprintf("已向来源 %s 发送下线指令", body.RealAddr)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

func (s *Server) handleGetServerLogs(w http.ResponseWriter, r *http.Request) {
	maxLines := 300
	if raw := r.URL.Query().Get("lines"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 2000 {
			maxLines = n
		}
	}
	snap, err := s.backend.GetServerLogs(r.Context(), maxLines)
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if snap.Lines == nil {
		snap.Lines = []string{}
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleGetOperationLogs(w http.ResponseWriter, r *http.Request) {
	entries, err := s.backend.GetOperationLogs(r.Context())
	if err != nil {
		writeBackendError(w, err)
		return
	}
	if entries == nil {
		entries = []OpLogEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}
