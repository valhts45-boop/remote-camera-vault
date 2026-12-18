package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hirochachacha/go-smb2/v2"
	"github.com/hirochachacha/go-smb2/v2/auth"
)

type camera struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Server      string `json:"server"`
	Share       string `json:"share"`
	Username    string `json:"username"`
	Password    string `json:"password,omitempty"`
	PasswordSet bool   `json:"passwordSet,omitempty"`
	Domain      string `json:"domain,omitempty"`
	RemotePath  string `json:"remotePath,omitempty"`
	Destination string `json:"destination"`
	Enabled     bool   `json:"enabled"`
}

type settings struct {
	IntervalSeconds  int      `json:"intervalSeconds"`
	SMBRetentionDays int      `json:"smbRetentionDays"`
	SSDRetentionDays int      `json:"ssdRetentionDays"`
	Cameras          []camera `json:"cameras"`
}

type logEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
}

type runStatus struct {
	Running            bool      `json:"running"`
	Trigger            string    `json:"trigger,omitempty"`
	StartedAt          time.Time `json:"startedAt,omitempty"`
	FinishedAt         time.Time `json:"finishedAt,omitempty"`
	CopiedFiles        int       `json:"copiedFiles"`
	ProgressBytes      int64     `json:"progressBytes"`
	ProgressTotal      int64     `json:"progressTotalBytes"`
	ProgressFiles      int       `json:"progressFilesDone"`
	ProgressTotalFiles int       `json:"progressTotalFiles"`
	ProgressCamera     string    `json:"progressCamera,omitempty"`
	CurrentFile        string    `json:"currentFile,omitempty"`
	LastError          string    `json:"lastError,omitempty"`
	NextRunAt          time.Time `json:"nextRunAt,omitempty"`
}

type app struct {
	mu         sync.RWMutex
	runMu      sync.Mutex
	config     settings
	status     runStatus
	logs       []logEntry
	configPath string
}

type progressWriter struct {
	writer io.Writer
	app    *app
}

func (w progressWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	if n > 0 {
		w.app.addProgressBytes(int64(n))
	}
	return n, err
}

func main() {
	configPath := os.Getenv("CONFIG_PATH")
	if configPath == "" {
		configPath = "/data/settings.json"
	}
	a := &app{configPath: configPath}
	if err := a.load(); err != nil {
		log.Fatal(err)
	}
	appUser := os.Getenv("APP_USER")
	if appUser == "" {
		appUser = "admin"
	}
	appPassword := os.Getenv("APP_PASSWORD")
	if appPassword == "" {
		log.Fatal("APP_PASSWORD must be set to protect the settings and SMB credentials")
	}
	a.addLog("info", "Remote Camera Vault запущен")
	go a.scheduler()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /api/status", a.handleStatus)
	mux.HandleFunc("GET /api/settings", a.handleSettings)
	mux.HandleFunc("PUT /api/settings", a.handleSettings)
	mux.HandleFunc("GET /api/logs", a.handleLogs)
	mux.HandleFunc("POST /api/sync", a.handleSync)
	mux.Handle("/", http.FileServer(http.Dir("web")))

	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}
	server := &http.Server{Addr: addr, Handler: basicAuth(mux, appUser, appPassword), ReadHeaderTimeout: 5 * time.Second}
	a.addLog("info", "Веб-интерфейс слушает "+addr)
	log.Fatal(server.ListenAndServe())
}

func basicAuth(next http.Handler, username, password string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			next.ServeHTTP(w, r)
			return
		}
		gotUser, gotPassword, ok := r.BasicAuth()
		userOK := subtle.ConstantTimeCompare([]byte(gotUser), []byte(username)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(gotPassword), []byte(password)) == 1
		if !ok || !userOK || !passOK {
			w.Header().Set("WWW-Authenticate", `Basic realm="Remote Camera Vault", charset="UTF-8"`)
			http.Error(w, "Требуется вход", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (a *app) load() error {
	a.config = settings{IntervalSeconds: 300, SMBRetentionDays: 7, SSDRetentionDays: 20, Cameras: []camera{}}
	data, err := os.ReadFile(a.configPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read settings: %w", err)
	}
	if err := json.Unmarshal(data, &a.config); err != nil {
		return fmt.Errorf("parse settings: %w", err)
	}
	// Give existing installs the retention periods requested for this setup.
	var present map[string]json.RawMessage
	if err := json.Unmarshal(data, &present); err != nil {
		return fmt.Errorf("parse settings fields: %w", err)
	}
	if _, ok := present["smbRetentionDays"]; !ok {
		a.config.SMBRetentionDays = 7
	}
	if _, ok := present["ssdRetentionDays"]; !ok {
		a.config.SSDRetentionDays = 20
	}
	if a.config.IntervalSeconds < 30 {
		a.config.IntervalSeconds = 300
	}
	if a.config.Cameras == nil {
		a.config.Cameras = []camera{}
	}
	return nil
}

func (a *app) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(a.configPath), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(a.config, "", "  ")
	if err != nil {
		return err
	}
	tmp := a.configPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	if err := os.Rename(tmp, a.configPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (a *app) handleStatus(w http.ResponseWriter, _ *http.Request) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	writeJSON(w, http.StatusOK, a.status)
}

func (a *app) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.mu.RLock()
		view := a.config
		view.Cameras = append([]camera(nil), a.config.Cameras...)
		a.mu.RUnlock()
		for i := range view.Cameras {
			view.Cameras[i].PasswordSet = view.Cameras[i].Password != ""
			view.Cameras[i].Password = ""
		}
		writeJSON(w, http.StatusOK, view)
	case http.MethodPut:
		var next settings
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&next); err != nil {
			http.Error(w, "Некорректный JSON: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := validate(&next); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		a.mu.Lock()
		previous := make(map[string]camera, len(a.config.Cameras))
		for _, c := range a.config.Cameras {
			previous[c.ID] = c
		}
		for i := range next.Cameras {
			if old, ok := previous[next.Cameras[i].ID]; ok && next.Cameras[i].Password == "" {
				next.Cameras[i].Password = old.Password
			}
		}
		a.config = next
		err := a.saveLocked()
		a.mu.Unlock()
		if err != nil {
			http.Error(w, "Не удалось сохранить настройки", http.StatusInternalServerError)
			return
		}
		a.addLog("info", "Настройки сохранены")
		writeJSON(w, http.StatusOK, map[string]bool{"saved": true})
	default:
		w.Header().Set("Allow", "GET, PUT")
		http.Error(w, "Метод не поддерживается", http.StatusMethodNotAllowed)
	}
}

func validate(s *settings) error {
	if s.IntervalSeconds < 30 || s.IntervalSeconds > 86400 {
		return errors.New("Интервал должен быть от 30 до 86400 секунд")
	}
	if s.SMBRetentionDays < 0 || s.SMBRetentionDays > 36500 || s.SSDRetentionDays < 0 || s.SSDRetentionDays > 36500 {
		return errors.New("Срок хранения должен быть от 0 до 36500 дней; 0 отключает автоудаление")
	}
	if len(s.Cameras) > 20 {
		return errors.New("Можно добавить не более 20 камер")
	}
	seen := map[string]bool{}
	for i := range s.Cameras {
		c := &s.Cameras[i]
		c.ID = strings.TrimSpace(c.ID)
		c.Name = strings.TrimSpace(c.Name)
		c.Server = strings.TrimSpace(c.Server)
		c.Share = strings.Trim(c.Share, " /\\")
		c.Username = strings.TrimSpace(c.Username)
		c.RemotePath = strings.Trim(strings.TrimSpace(c.RemotePath), "/")
		c.Destination = filepath.Clean(strings.TrimSpace(c.Destination))
		if c.ID == "" || len(c.ID) > 64 || strings.ContainsAny(c.ID, `/\\`) {
			return errors.New("У каждой камеры должен быть короткий уникальный ID")
		}
		if seen[c.ID] {
			return errors.New("ID камер должны быть уникальными")
		}
		seen[c.ID] = true
		if c.Name == "" || c.Server == "" || c.Share == "" || c.Destination == "." || c.Destination == string(filepath.Separator) || !filepath.IsAbs(c.Destination) {
			return errors.New("Для каждой камеры укажите имя, сервер SMB, шару и абсолютный путь назначения")
		}
		if len(c.Password) > 1024 || len(c.Username) > 256 || len(c.Server) > 255 || len(c.Share) > 255 {
			return errors.New("Одно из полей камеры слишком длинное")
		}
	}
	return nil
}

func (a *app) handleLogs(w http.ResponseWriter, _ *http.Request) {
	a.mu.RLock()
	entries := append([]logEntry(nil), a.logs...)
	a.mu.RUnlock()
	writeJSON(w, http.StatusOK, entries)
}

func (a *app) handleSync(w http.ResponseWriter, _ *http.Request) {
	if !a.startSync("вручную") {
		http.Error(w, "Синхронизация уже выполняется", http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
}

func (a *app) scheduler() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		a.mu.Lock()
		interval := time.Duration(a.config.IntervalSeconds) * time.Second
		due := a.status.StartedAt.IsZero() || time.Since(a.status.StartedAt) >= interval
		if due {
			a.status.NextRunAt = time.Now().Add(interval)
		}
		a.mu.Unlock()
		if due {
			a.startSync("по расписанию")
		}
	}
}

func (a *app) startSync(trigger string) bool {
	if !a.runMu.TryLock() {
		return false
	}
	a.mu.Lock()
	a.status.Running = true
	a.status.Trigger = trigger
	a.status.StartedAt = time.Now()
	a.status.NextRunAt = a.status.StartedAt.Add(time.Duration(a.config.IntervalSeconds) * time.Second)
	a.status.LastError = ""
	a.status.CopiedFiles = 0
	a.status.ProgressBytes = 0
	a.status.ProgressTotal = 0
	a.status.ProgressFiles = 0
	a.status.ProgressTotalFiles = 0
	a.status.ProgressCamera = ""
	a.status.CurrentFile = ""
	cfg := a.config
	a.mu.Unlock()
	go func() {
		defer a.runMu.Unlock()
		copied, errs := 0, []string{}
		for _, c := range cfg.Cameras {
			if !c.Enabled {
				continue
			}
			n, err := a.syncCamera(c, cfg.SMBRetentionDays)
			copied += n
			if cfg.SSDRetentionDays > 0 {
				removed, pruneErr := a.pruneLocalVideos(c.Destination, cfg.SSDRetentionDays)
				if removed > 0 {
					a.addLog("info", fmt.Sprintf("%s: удалено старых файлов с SSD — %d", c.Name, removed))
				}
				if pruneErr != nil {
					err = errors.Join(err, fmt.Errorf("очистка SSD: %w", pruneErr))
				}
			}
			if err != nil {
				errs = append(errs, c.Name+": "+err.Error())
				a.addLog("error", c.Name+": "+err.Error())
			}
		}
		a.mu.Lock()
		a.status.Running = false
		a.status.FinishedAt = time.Now()
		a.status.CopiedFiles = copied
		if len(errs) > 0 {
			a.status.LastError = strings.Join(errs, "; ")
		}
		a.status.NextRunAt = time.Now().Add(time.Duration(cfg.IntervalSeconds) * time.Second)
		a.mu.Unlock()
		if len(errs) == 0 {
			a.addLog("success", fmt.Sprintf("Синхронизация завершена: скопировано файлов — %d", copied))
		}
	}()
	return true
}

func (a *app) syncCamera(c camera, smbRetentionDays int) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	credentials := auth.NTLMCredential{User: c.Username, Password: c.Password}
	if c.Domain != "" {
		credentials.Domain = c.Domain
	}
	dialer := &smb2.Dialer{Credentials: credentials, TransportDialer: smb2.TCPDialer{Dialer: &net.Dialer{Timeout: 15 * time.Second}}}
	session, err := dialer.Dial(ctx, c.Server)
	if err != nil {
		return 0, fmt.Errorf("подключение SMB: %w", err)
	}
	defer session.Close()
	share, err := session.Mount(ctx, c.Share)
	if err != nil {
		return 0, fmt.Errorf("подключение к шаре %q: %w", c.Share, err)
	}
	defer share.Unmount(context.Background())
	root := path.Clean(c.RemotePath)
	if root == "" {
		root = "."
	}
	remoteFS := share.WithContext(ctx)
	progressFiles, progressBytes, err := countVideoFiles(remoteFS, root)
	if err != nil {
		return 0, fmt.Errorf("подсчёт файлов: %w", err)
	}
	a.setCameraProgress(c.Name, progressFiles, progressBytes)
	copied := 0
	err = fs.WalkDir(remoteFS, root, func(remoteName string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || time.Since(info.ModTime()) < 2*time.Minute {
			return nil
		}
		rel := remoteName
		if root != "." {
			if remoteName == root {
				return nil
			}
			prefix := strings.TrimSuffix(root, "/") + "/"
			if !strings.HasPrefix(remoteName, prefix) {
				return nil
			}
			rel = strings.TrimPrefix(remoteName, prefix)
		}
		if rel == "" || strings.HasPrefix(rel, "../") {
			return nil
		}
		if !isVideo(rel) {
			return nil
		}
		a.setCurrentFile(filepath.Base(rel))
		dst := filepath.Join(c.Destination, filepath.FromSlash(rel))
		check, err := filepath.Rel(c.Destination, dst)
		if err != nil || check == ".." || strings.HasPrefix(check, ".."+string(filepath.Separator)) {
			return nil
		}
		if existing, err := os.Stat(dst); err == nil && existing.Size() == info.Size() {
			a.completeProgressFile(info.Size(), false)
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0750); err != nil {
			return err
		}
		tmp := dst + ".partial"
		_ = os.Remove(tmp)
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0640)
		if err != nil {
			return err
		}
		in, err := share.Open(ctx, remoteName)
		if err != nil {
			out.Close()
			os.Remove(tmp)
			return err
		}
		_, copyErr := io.Copy(progressWriter{writer: out, app: a}, in.WithContext(ctx))
		// The SMB reader must keep the request context, while the local writer
		// reports each successfully written chunk to the live status endpoint.
		closeRemoteErr := in.Close(ctx)
		syncErr := out.Sync()
		closeErr := out.Close()
		if copyErr != nil {
			os.Remove(tmp)
			return copyErr
		}
		if closeRemoteErr != nil {
			os.Remove(tmp)
			return closeRemoteErr
		}
		if syncErr != nil {
			os.Remove(tmp)
			return syncErr
		}
		if closeErr != nil {
			os.Remove(tmp)
			return closeErr
		}
		if err := os.Rename(tmp, dst); err != nil {
			os.Remove(tmp)
			return err
		}
		if err := os.Chtimes(dst, info.ModTime(), info.ModTime()); err != nil {
			a.addLog("error", fmt.Sprintf("%s: не удалось сохранить дату файла %s: %v", c.Name, filepath.Base(dst), err))
		}
		copied++
		a.completeProgressFile(0, true)
		a.addLog("info", c.Name+": сохранён "+filepath.Base(dst))
		return nil
	})
	var syncErr error
	if err != nil {
		syncErr = fmt.Errorf("чтение файлов: %w", err)
	} else {
		a.addLog("info", fmt.Sprintf("%s: проверена SMB-папка %s", c.Name, root))
	}
	// Remove old source recordings only after a complete SMB scan and only when
	// an equal-sized copy is present on the SSD.
	if syncErr == nil && smbRetentionDays > 0 {
		removed, pruneErr := a.pruneRemoteVideos(ctx, share, root, c, smbRetentionDays)
		if removed > 0 {
			a.addLog("info", fmt.Sprintf("%s: удалено старых файлов с SMB — %d", c.Name, removed))
		}
		if pruneErr != nil {
			syncErr = errors.Join(syncErr, fmt.Errorf("очистка SMB: %w", pruneErr))
		}
	}
	return copied, syncErr
}

func countVideoFiles(remoteFS fs.FS, root string) (int, int64, error) {
	count := 0
	var totalBytes int64
	err := fs.WalkDir(remoteFS, root, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !isVideo(name) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			// A camera may rotate a file between directory listing and stat.
			return nil
		}
		if info.Mode().IsRegular() && time.Since(info.ModTime()) >= 2*time.Minute {
			count++
			totalBytes += info.Size()
		}
		return nil
	})
	return count, totalBytes, err
}

func (a *app) setCameraProgress(name string, files int, totalBytes int64) {
	a.mu.Lock()
	a.status.ProgressCamera = name
	a.status.ProgressFiles = 0
	a.status.ProgressTotalFiles = files
	a.status.ProgressBytes = 0
	a.status.ProgressTotal = totalBytes
	a.status.CurrentFile = ""
	a.mu.Unlock()
}

func (a *app) setCurrentFile(name string) {
	a.mu.Lock()
	a.status.CurrentFile = name
	a.mu.Unlock()
}

func (a *app) addProgressBytes(n int64) {
	a.mu.Lock()
	a.status.ProgressBytes += n
	a.mu.Unlock()
}

func (a *app) completeProgressFile(size int64, copied bool) {
	a.mu.Lock()
	if !copied {
		a.status.ProgressBytes += size
	}
	a.status.ProgressFiles++
	if copied {
		a.status.CopiedFiles++
	}
	a.status.CurrentFile = ""
	a.mu.Unlock()
}

func (a *app) pruneRemoteVideos(ctx context.Context, share *smb2.Share, root string, c camera, days int) (int, error) {
	if days <= 0 {
		return 0, nil
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	remoteFS := share.WithContext(ctx)
	removed := 0
	var removeErrs []error
	err := fs.WalkDir(remoteFS, root, func(remoteName string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !isVideo(remoteName) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) {
			return nil
		}
		rel, ok := remoteRelativePath(root, remoteName)
		if !ok {
			return nil
		}
		dst := filepath.Join(c.Destination, filepath.FromSlash(rel))
		check, err := filepath.Rel(c.Destination, dst)
		if err != nil || check == ".." || strings.HasPrefix(check, ".."+string(filepath.Separator)) {
			return nil
		}
		localInfo, err := os.Stat(dst)
		if err != nil || !localInfo.Mode().IsRegular() || localInfo.Size() != info.Size() {
			return nil
		}
		if err := share.Remove(ctx, remoteName); err != nil {
			removeErrs = append(removeErrs, fmt.Errorf("%s: %w", remoteName, err))
			return nil
		}
		removed++
		a.addLog("info", c.Name+": удалён старый SMB-файл "+filepath.Base(remoteName))
		return nil
	})
	if err != nil {
		removeErrs = append(removeErrs, err)
	}
	return removed, errors.Join(removeErrs...)
}

func (a *app) pruneLocalVideos(destination string, days int) (int, error) {
	if days <= 0 {
		return 0, nil
	}
	root, err := filepath.Abs(destination)
	if err != nil {
		return 0, err
	}
	if root == string(filepath.Separator) {
		return 0, errors.New("путь назначения не может быть корнем диска")
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	removed := 0
	var removeErrs []error
	err = filepath.WalkDir(root, func(file string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			removeErrs = append(removeErrs, walkErr)
			return nil
		}
		if entry.IsDir() || !isVideo(file) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			removeErrs = append(removeErrs, err)
			return nil
		}
		if !info.Mode().IsRegular() || !info.ModTime().Before(cutoff) {
			return nil
		}
		rel, err := filepath.Rel(root, file)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil
		}
		if err := os.Remove(file); err != nil {
			removeErrs = append(removeErrs, fmt.Errorf("%s: %w", rel, err))
			return nil
		}
		removed++
		a.addLog("info", "Удалён старый файл с SSD: "+filepath.Base(file))
		return nil
	})
	if err != nil {
		removeErrs = append(removeErrs, err)
	}
	return removed, errors.Join(removeErrs...)
}

func remoteRelativePath(root, remoteName string) (string, bool) {
	remoteName = path.Clean(remoteName)
	rel := remoteName
	if root != "." {
		prefix := strings.TrimSuffix(root, "/") + "/"
		if !strings.HasPrefix(remoteName, prefix) {
			return "", false
		}
		rel = strings.TrimPrefix(remoteName, prefix)
	}
	if rel == "" || rel == "." || path.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return rel, true
}

func isVideo(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".mp4", ".m4v", ".mov", ".avi", ".mkv", ".ts", ".dav", ".h264", ".264":
		return true
	default:
		return false
	}
}

func (a *app) addLog(level, message string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.logs = append(a.logs, logEntry{Time: time.Now(), Level: level, Message: message})
	if len(a.logs) > 500 {
		a.logs = append([]logEntry(nil), a.logs[len(a.logs)-500:]...)
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
