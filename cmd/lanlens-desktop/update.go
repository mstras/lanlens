//go:build desktop

package main

// In-app updates for the desktop app. The app asks GitHub for the latest release, the
// page shows a banner when it's newer, and one click downloads it and swaps it in place:
// the .exe or binary on Windows and Linux, the whole LANLens.app on macOS. If the app's
// folder isn't writable the download lands in Downloads instead and is shown in the file
// manager.

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mstras/lanlens/internal/sysexec"
)

const releasesAPI = "https://api.github.com/repos/mstras/lanlens/releases/latest"

type ghAsset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
}

type ghRelease struct {
	Tag    string    `json:"tag_name"`
	URL    string    `json:"html_url"`
	Body   string    `json:"body"`
	Draft  bool      `json:"draft"`
	Pre    bool      `json:"prerelease"`
	Assets []ghAsset `json:"assets"`
}

// UpdateInfo is what the page sees.
type UpdateInfo struct {
	Available  bool   `json:"available"`
	Current    string `json:"current"`
	Latest     string `json:"latest"`
	URL        string `json:"url"`
	Notes      string `json:"notes"`
	Size       int64  `json:"size"`
	CanInstall bool   `json:"can_install"`
	State      string `json:"state"` // "", "downloading", "ready" (restart to finish), "saved" (in Downloads)
	SavedTo    string `json:"saved_to,omitempty"`
	Error      string `json:"error,omitempty"`
}

// installedExe is this program's path, resolved at start: once an update has moved the
// running file aside, os.Executable would point at the old copy.
var installedExe = func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		return r
	}
	return exe
}()

type updater struct {
	mu      sync.Mutex
	current string
	rel     *ghRelease
	checked time.Time
	state   string
	savedTo string
}

var http2 = &http.Client{Timeout: 20 * time.Second}

func newUpdater(version string) *updater {
	u := &updater{current: version}
	go u.cleanup()
	return u
}

// assetName is the release file this build updates from, or "" if there isn't one.
func assetName() string {
	switch runtime.GOOS {
	case "windows":
		return "LANLens-Desktop-windows-amd64.exe" // also runs on Windows on Arm
	case "darwin":
		return "LANLens-Desktop-macos-universal.zip"
	case "linux":
		if runtime.GOARCH == "amd64" {
			return "LANLens-Desktop-linux-amd64"
		}
	}
	return ""
}

func parseVer(v string) ([3]int, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(v, "-+"); i >= 0 {
		v = v[:i]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

// newer reports whether version a is newer than b. Unparseable versions (dev builds) never are.
func newer(a, b string) bool {
	va, ok1 := parseVer(a)
	vb, ok2 := parseVer(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < 3; i++ {
		if va[i] != vb[i] {
			return va[i] > vb[i]
		}
	}
	return false
}

func (u *updater) fetch(force bool) (*ghRelease, error) {
	u.mu.Lock()
	if !force && u.rel != nil && time.Since(u.checked) < time.Hour {
		r := u.rel
		u.mu.Unlock()
		return r, nil
	}
	u.mu.Unlock()
	req, _ := http.NewRequest("GET", releasesAPI, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "LANLens-Desktop/"+u.current)
	resp, err := http2.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	var r ghRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r); err != nil {
		return nil, err
	}
	if r.Draft || r.Pre {
		return nil, errors.New("no stable release")
	}
	u.mu.Lock()
	u.rel, u.checked = &r, time.Now()
	u.mu.Unlock()
	return &r, nil
}

func (r *ghRelease) asset() *ghAsset {
	name := assetName()
	for i := range r.Assets {
		if r.Assets[i].Name == name {
			return &r.Assets[i]
		}
	}
	return nil
}

// Check is bound to the page as window.lanlensUpdateCheck(force).
func (u *updater) Check(force bool) (UpdateInfo, error) {
	info := UpdateInfo{Current: u.current}
	r, err := u.fetch(force)
	u.mu.Lock()
	info.State, info.SavedTo = u.state, u.savedTo
	u.mu.Unlock()
	if err != nil {
		info.Error = "Couldn't check for updates: " + err.Error()
		return info, nil
	}
	info.Latest, info.URL, info.Notes = r.Tag, r.URL, r.Body
	info.Available = newer(r.Tag, u.current)
	if a := r.asset(); a != nil {
		info.CanInstall, info.Size = true, a.Size
	}
	return info, nil
}

// Install is bound as window.lanlensUpdateInstall(). It downloads the new version and puts
// it in place; the page then offers a restart.
func (u *updater) Install() (UpdateInfo, error) {
	u.mu.Lock()
	if u.state == "downloading" {
		u.mu.Unlock()
		return UpdateInfo{}, errors.New("already downloading")
	}
	u.state = "downloading"
	u.mu.Unlock()
	state, saved, err := u.install()
	u.mu.Lock()
	if err != nil {
		u.state = ""
	} else {
		u.state, u.savedTo = state, saved
	}
	u.mu.Unlock()
	if err != nil {
		return UpdateInfo{}, err
	}
	return u.Check(false)
}

func (u *updater) install() (state, saved string, err error) {
	r, err := u.fetch(false)
	if err != nil {
		return "", "", err
	}
	if !newer(r.Tag, u.current) {
		return "", "", errors.New("you already have the latest version")
	}
	a := r.asset()
	if a == nil {
		return "", "", errors.New("this release has no download for your system")
	}
	if runtime.GOOS == "darwin" {
		if app := appBundle(); app != "" {
			if err := replaceApp(a, app); err == nil {
				return "ready", "", nil
			}
		}
	} else if installedExe != "" {
		if err := replaceExe(a, installedExe); err == nil {
			noteInstalledVersion(r.Tag)
			return "ready", "", nil
		}
	}
	// The app's own folder isn't writable (or isn't a normal install): save to Downloads.
	dst := filepath.Join(downloadsDir(), a.Name)
	if err := download(a, dst); err != nil {
		return "", "", err
	}
	if runtime.GOOS != "windows" && !strings.HasSuffix(dst, ".zip") {
		_ = os.Chmod(dst, 0o755)
	}
	reveal(dst)
	return "saved", dst, nil
}

// download fetches a release asset to dst (via dst+".part"), checking size and, when GitHub
// publishes one, the SHA-256 digest.
func download(a *ghAsset, dst string) error {
	if !strings.HasPrefix(a.URL, "https://github.com/") {
		return errors.New("unexpected download location")
	}
	c := &http.Client{Timeout: 15 * time.Minute}
	req, _ := http.NewRequest("GET", a.URL, nil)
	req.Header.Set("User-Agent", "LANLens-Desktop")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download failed: %s", resp.Status)
	}
	part := dst + ".part"
	f, err := os.OpenFile(part, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && a.Size > 0 && n != a.Size {
		err = fmt.Errorf("download was cut short (%d of %d bytes)", n, a.Size)
	}
	if err == nil && strings.HasPrefix(a.Digest, "sha256:") && hex.EncodeToString(h.Sum(nil)) != strings.TrimPrefix(a.Digest, "sha256:") {
		err = errors.New("download didn't match its checksum")
	}
	if err != nil {
		os.Remove(part)
		return err
	}
	os.Remove(dst)
	return os.Rename(part, dst)
}

// replaceExe swaps the running binary for the new one. Windows lets a running .exe be
// renamed (not deleted), so the old one is moved aside and removed on the next start.
func replaceExe(a *ghAsset, exe string) error {
	newPath, oldPath := exe+".new", exe+".old"
	if err := download(a, newPath); err != nil {
		return err
	}
	if os.Remove(oldPath) != nil && fileExists(oldPath) {
		// still in use (the background scanner may be running it): pick another name
		oldPath = fmt.Sprintf("%s.old-%d", exe, time.Now().Unix())
	}
	if err := os.Rename(exe, oldPath); err != nil {
		os.Remove(newPath)
		return err
	}
	if err := os.Rename(newPath, exe); err != nil {
		_ = os.Rename(oldPath, exe)
		os.Remove(newPath)
		return err
	}
	if runtime.GOOS != "windows" {
		os.Remove(oldPath)
	}
	return nil
}

// appBundle is the LANLens.app this process runs from, or "".
func appBundle() string {
	exe := installedExe
	if exe == "" {
		return ""
	}
	app := filepath.Dir(filepath.Dir(filepath.Dir(exe))) // …/LANLens.app/Contents/MacOS/LANLens
	if !strings.HasSuffix(app, ".app") {
		return ""
	}
	return app
}

// replaceApp unpacks the new LANLens.app beside the current one and swaps the two.
func replaceApp(a *ghAsset, app string) error {
	parent := filepath.Dir(app)
	work, err := os.MkdirTemp(parent, ".lanlens-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	zipPath := filepath.Join(work, a.Name)
	if err := download(a, zipPath); err != nil {
		return err
	}
	if err := unzip(zipPath, work); err != nil {
		return err
	}
	fresh := filepath.Join(work, "LANLens.app")
	if _, err := os.Stat(filepath.Join(fresh, "Contents", "MacOS", "LANLens")); err != nil {
		return errors.New("the download didn't contain LANLens.app")
	}
	old := filepath.Join(work, "previous.app")
	if err := os.Rename(app, old); err != nil {
		return err
	}
	if err := os.Rename(fresh, app); err != nil {
		_ = os.Rename(old, app)
		return err
	}
	return nil
}

func unzip(src, dir string) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer zr.Close()
	root := filepath.Clean(dir) + string(os.PathSeparator)
	for _, f := range zr.File {
		p := filepath.Join(dir, f.Name)
		if !strings.HasPrefix(p, root) {
			return errors.New("bad path in update archive")
		}
		mode := f.Mode()
		switch {
		case f.FileInfo().IsDir():
			if err := os.MkdirAll(p, 0o755); err != nil {
				return err
			}
			continue
		case mode&os.ModeSymlink != 0:
			rc, err := f.Open()
			if err != nil {
				return err
			}
			target, _ := io.ReadAll(io.LimitReader(rc, 4096))
			rc.Close()
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			if err := os.Symlink(string(target), p); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		perm := mode.Perm()
		if strings.Contains(f.Name, "/Contents/MacOS/") || perm&0o100 != 0 {
			perm = 0o755
		} else if perm == 0 {
			perm = 0o644
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		rc.Close()
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// cleanup removes what an earlier update left behind.
func (u *updater) cleanup() {
	time.Sleep(3 * time.Second) // let the previous process exit first
	if exe := installedExe; exe != "" {
		old, _ := filepath.Glob(exe + ".old*")
		for _, o := range old {
			os.Remove(o)
		}
		os.Remove(exe + ".new.part")
	}
	if app := appBundle(); app != "" {
		if m, _ := filepath.Glob(filepath.Join(filepath.Dir(app), ".lanlens-update-*")); len(m) > 0 {
			for _, d := range m {
				os.RemoveAll(d)
			}
		}
	}
}

// relaunchEnv tells the new copy to wait for this one to let go of the UI port.
const relaunchEnv = "LANLENS_RELAUNCHED=1"

// relaunch starts the installed (new) version as a separate process.
func relaunch() error {
	if runtime.GOOS == "darwin" {
		if app := appBundle(); app != "" {
			return exec.Command("open", "-n", "--env", relaunchEnv, app).Start()
		}
	}
	if installedExe == "" {
		return errors.New("can't find the installed app")
	}
	c := exec.Command(installedExe)
	c.Env = append(os.Environ(), relaunchEnv)
	return c.Start()
}

// waitForHandover is called at start by a relaunched copy: it gives the previous copy a few
// seconds to close the UI port, so this one serves the (new) UI itself.
func waitForHandover() {
	if os.Getenv("LANLENS_RELAUNCHED") == "" {
		return
	}
	os.Unsetenv("LANLENS_RELAUNCHED")
	for i := 0; i < 30 && serviceRunning(); i++ {
		time.Sleep(200 * time.Millisecond)
	}
}

// noteInstalledVersion updates the version shown in Windows Settings > Apps when LANLens
// was installed with the installer (per-user, key "LANLens_is1").
func noteInstalledVersion(tag string) {
	if runtime.GOOS != "windows" {
		return
	}
	key := `HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\LANLens_is1`
	if sysexec.Command("reg", "query", key).Run() != nil {
		return
	}
	v := strings.TrimPrefix(tag, "v")
	_ = sysexec.Command("reg", "add", key, "/v", "DisplayVersion", "/d", v, "/f").Run()
	_ = sysexec.Command("reg", "add", key, "/v", "DisplayName", "/d", "LANLens", "/f").Run()
}

func downloadsDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return os.TempDir()
	}
	if d := filepath.Join(home, "Downloads"); isDir(d) {
		return d
	}
	return home
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func isDir(p string) bool { st, err := os.Stat(p); return err == nil && st.IsDir() }

// reveal shows a file in the system file manager.
func reveal(p string) {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("explorer", "/select,", p).Start()
	case "darwin":
		_ = exec.Command("open", "-R", p).Start()
	default:
		_ = exec.Command("xdg-open", filepath.Dir(p)).Start()
	}
}

// openURL opens a GitHub page in the default browser. Only github.com links are allowed.
func openURL(u string) error {
	if !strings.HasPrefix(u, "https://github.com/") {
		return errors.New("only GitHub links can be opened")
	}
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	case "darwin":
		return exec.Command("open", u).Start()
	default:
		return exec.Command("xdg-open", u).Start()
	}
}
