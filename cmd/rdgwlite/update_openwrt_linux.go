//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	openWrtReleasesAPI = "https://api.github.com/repos/ituff/RDGWLite/releases"
	openWrtCDNPrefix   = "https://jscdn.msone.top/"
	openWrtStatusPath  = "/tmp/rdgwlite-update-status.json"
)

var updateTagPattern = regexp.MustCompile(`^v?([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?)$`)

type openWrtUpdateInfo struct {
	CurrentVersion string `json:"current_version"`
	Version        string `json:"version"`
	Architecture   string `json:"architecture"`
	Available      bool   `json:"available"`
	CurrentAhead   bool   `json:"current_ahead"`
	PackageName    string `json:"package_name"`
	PackageSize    int64  `json:"package_size"`
	PublishedAt    string `json:"published_at"`
	ReleaseNotes   string `json:"release_notes"`
}

type openWrtUpdateStatus struct {
	Phase     string `json:"phase"`
	Version   string `json:"version,omitempty"`
	Message   string `json:"message,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

type githubRelease struct {
	TagName     string        `json:"tag_name"`
	Draft       bool          `json:"draft"`
	PublishedAt string        `json:"published_at"`
	Body        string        `json:"body"`
	Assets      []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

func inspectOpenWrtUpdate(ctx context.Context) (openWrtUpdateInfo, error) {
	architecture, err := openWrtArchitecture(ctx)
	if err != nil {
		return openWrtUpdateInfo{}, err
	}
	var releases []githubRelease
	payload, err := fetchOpenWrtURL(ctx, openWrtReleasesAPI, 4<<20)
	if err != nil {
		return openWrtUpdateInfo{}, fmt.Errorf("cannot read GitHub releases: %w", err)
	}
	if err := json.Unmarshal(payload, &releases); err != nil {
		return openWrtUpdateInfo{}, errors.New("GitHub returned an invalid release list")
	}
	return selectOpenWrtUpdate(releases, architecture, normalizedUpdateVersion(release))
}

func selectOpenWrtUpdate(releases []githubRelease, architecture, current string) (openWrtUpdateInfo, error) {
	var selected openWrtUpdateInfo
	for _, candidate := range releases {
		version := normalizedUpdateVersion(candidate.TagName)
		if candidate.Draft || version == "" {
			continue
		}
		prefix := "luci-app-rdgwlite_" + version
		suffix := "_" + architecture + ".ipk"
		var packageAsset githubAsset
		var packageRevision uint64
		for _, asset := range candidate.Assets {
			if !validGitHubAssetURL(asset.BrowserDownloadURL) {
				continue
			}
			if asset.Name == prefix+suffix {
				packageAsset = asset
				break
			}
			legacyPrefix := prefix + "-"
			if !strings.HasPrefix(asset.Name, legacyPrefix) || !strings.HasSuffix(asset.Name, suffix) {
				continue
			}
			revisionText := strings.TrimSuffix(strings.TrimPrefix(asset.Name, legacyPrefix), suffix)
			revision, err := strconv.ParseUint(revisionText, 10, 64)
			if err == nil && revision > packageRevision && revision <= 999 {
				packageAsset, packageRevision = asset, revision
			}
		}
		if packageAsset.Name == "" || (selected.Version != "" && compareUpdateVersions(version, selected.Version) <= 0) {
			continue
		}
		comparison := compareUpdateVersions(version, current)
		selected = openWrtUpdateInfo{
			CurrentVersion: current,
			Version:        version,
			Architecture:   architecture,
			Available:      comparison > 0,
			CurrentAhead:   comparison < 0,
			PackageName:    packageAsset.Name,
			PackageSize:    packageAsset.Size,
			PublishedAt:    candidate.PublishedAt,
			ReleaseNotes:   truncateRunes(strings.TrimSpace(candidate.Body), 2000),
		}
	}
	if selected.Version != "" {
		return selected, nil
	}
	return openWrtUpdateInfo{}, fmt.Errorf("no GitHub release package is available for OpenWrt architecture %s", architecture)
}

func normalizedUpdateVersion(tag string) string {
	matches := updateTagPattern.FindStringSubmatch(strings.TrimSpace(tag))
	if len(matches) != 2 {
		return ""
	}
	return matches[1]
}

func compareUpdateVersions(left, right string) int {
	if right == "" {
		return 1
	}
	a := strings.SplitN(left, "-", 2)
	b := strings.SplitN(right, "-", 2)
	var an, bn [3]uint64
	for i, value := range strings.Split(a[0], ".") {
		an[i], _ = strconv.ParseUint(value, 10, 64)
	}
	for i, value := range strings.Split(b[0], ".") {
		bn[i], _ = strconv.ParseUint(value, 10, 64)
	}
	for i := range an {
		if an[i] < bn[i] {
			return -1
		}
		if an[i] > bn[i] {
			return 1
		}
	}
	if len(a) == 1 && len(b) > 1 {
		return 1
	}
	if len(a) > 1 && len(b) == 1 {
		return -1
	}
	if len(a) == 1 {
		return 0
	}
	ai, bi := strings.Split(a[1], "."), strings.Split(b[1], ".")
	for i := 0; i < len(ai) && i < len(bi); i++ {
		av, ae := strconv.ParseUint(ai[i], 10, 64)
		bv, be := strconv.ParseUint(bi[i], 10, 64)
		switch {
		case ae == nil && be == nil && av < bv:
			return -1
		case ae == nil && be == nil && av > bv:
			return 1
		case ae == nil && be != nil:
			return -1
		case ae != nil && be == nil:
			return 1
		case ae != nil && be != nil && ai[i] < bi[i]:
			return -1
		case ae != nil && be != nil && ai[i] > bi[i]:
			return 1
		}
	}
	if len(ai) < len(bi) {
		return -1
	}
	if len(ai) > len(bi) {
		return 1
	}
	return 0
}

func openWrtArchitecture(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, "/bin/opkg", "print-architecture")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("online update requires opkg architecture information: %w", err)
	}
	priorities := map[string]int{}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != "arch" {
			continue
		}
		priority, err := strconv.Atoi(fields[2])
		if err != nil {
			continue
		}
		priorities[fields[1]] = priority
	}
	var candidates []string
	for name := range priorities {
		if name == "x86_64" || name == "aarch64_generic" || strings.HasPrefix(name, "aarch64_cortex-") {
			candidates = append(candidates, name)
		}
	}
	if len(candidates) == 0 {
		return "", errors.New("no compatible RDGWLite package architecture was reported by opkg")
	}
	sort.Slice(candidates, func(i, j int) bool {
		if priorities[candidates[i]] == priorities[candidates[j]] {
			return candidates[i] < candidates[j]
		}
		return priorities[candidates[i]] > priorities[candidates[j]]
	})
	return candidates[0], nil
}

func validGitHubAssetURL(value string) bool {
	return strings.HasPrefix(value, "https://github.com/ituff/RDGWLite/releases/download/")
}

func fetchOpenWrtURL(ctx context.Context, source string, maxBytes int64) ([]byte, error) {
	var lastErr error
	for _, address := range []string{source, openWrtCDNPrefix + source} {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, err
		}
		request.Header.Set("User-Agent", "RDGWLite-LuCI/"+release)
		request.Header.Set("Accept", "application/vnd.github+json, application/octet-stream")
		response, err := (&http.Client{Timeout: 45 * time.Second}).Do(request)
		if err != nil {
			lastErr = err
			continue
		}
		if response.StatusCode != http.StatusOK {
			response.Body.Close()
			lastErr = fmt.Errorf("HTTP %s", response.Status)
			continue
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
		response.Body.Close()
		if err != nil {
			lastErr = err
			continue
		}
		if int64(len(body)) > maxBytes {
			return nil, errors.New("download exceeded the allowed size")
		}
		return body, nil
	}
	return nil, lastErr
}

func startOpenWrtUpdate() error {
	if os.Geteuid() != 0 {
		return errors.New("update installation requires the OpenWrt management service")
	}
	if status, err := readOpenWrtUpdateStatus(); err == nil && status.Phase != "completed" && status.Phase != "failed" &&
		time.Since(parseUpdateTime(status.UpdatedAt)) < 15*time.Minute {
		return errors.New("an online update is already running")
	}
	if err := writeOpenWrtUpdateStatus(openWrtUpdateStatus{Phase: "starting", Message: "Preparing the verified OpenWrt package"}); err != nil {
		return err
	}
	log, err := os.OpenFile("/tmp/rdgwlite-update.log", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		log.Close()
		return err
	}
	command := exec.Command(executable, "openwrt", "update-worker")
	command.Stdin = nil
	command.Stdout, command.Stderr = log, log
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := command.Start(); err != nil {
		log.Close()
		_ = writeOpenWrtUpdateStatus(openWrtUpdateStatus{Phase: "failed", Message: err.Error()})
		return err
	}
	_ = log.Close()
	return nil
}

func runOpenWrtUpdate(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("online update worker must run as root")
	}
	status := openWrtUpdateStatus{Phase: "checking", Message: "Checking the latest hardware-compatible release"}
	_ = writeOpenWrtUpdateStatus(status)
	info, err := inspectOpenWrtUpdate(ctx)
	if err != nil {
		return finishOpenWrtUpdateFailure(status, err)
	}
	status.Version = info.Version
	if !info.Available {
		return finishOpenWrtUpdateFailure(status, errors.New("no newer compatible release is available"))
	}
	status.Phase, status.Message = "downloading", "Downloading the release checksum and package"
	_ = writeOpenWrtUpdateStatus(status)
	releases, err := fetchOpenWrtURL(ctx, openWrtReleasesAPI, 4<<20)
	if err != nil {
		return finishOpenWrtUpdateFailure(status, err)
	}
	var all []githubRelease
	if err := json.Unmarshal(releases, &all); err != nil {
		return finishOpenWrtUpdateFailure(status, errors.New("GitHub returned an invalid release list"))
	}
	var selected *githubRelease
	for i := range all {
		if normalizedUpdateVersion(all[i].TagName) == info.Version && !all[i].Draft {
			selected = &all[i]
			break
		}
	}
	if selected == nil {
		return finishOpenWrtUpdateFailure(status, errors.New("the selected release is no longer available"))
	}
	packageName := info.PackageName
	var packageAsset, checksumAsset githubAsset
	for _, asset := range selected.Assets {
		if asset.Name == packageName && validGitHubAssetURL(asset.BrowserDownloadURL) {
			packageAsset = asset
		}
		if asset.Name == "SHA256SUMS" && validGitHubAssetURL(asset.BrowserDownloadURL) {
			checksumAsset = asset
		}
	}
	if packageAsset.Name == "" || checksumAsset.Name == "" {
		return finishOpenWrtUpdateFailure(status, errors.New("release package or SHA256SUMS is missing"))
	}
	checksumBytes, err := fetchOpenWrtURL(ctx, checksumAsset.BrowserDownloadURL, 1<<20)
	if err != nil {
		return finishOpenWrtUpdateFailure(status, fmt.Errorf("cannot download SHA256SUMS: %w", err))
	}
	expected := releaseChecksum(checksumBytes, packageName)
	if expected == "" {
		return finishOpenWrtUpdateFailure(status, errors.New("SHA256SUMS does not contain the selected architecture package"))
	}
	packageBytes, err := fetchOpenWrtURL(ctx, packageAsset.BrowserDownloadURL, 128<<20)
	if err != nil {
		return finishOpenWrtUpdateFailure(status, fmt.Errorf("package download failed: %w", err))
	}
	actual := sha256.Sum256(packageBytes)
	if !strings.EqualFold(hex.EncodeToString(actual[:]), expected) {
		return finishOpenWrtUpdateFailure(status, errors.New("downloaded package SHA-256 does not match SHA256SUMS"))
	}
	packageFile, err := os.CreateTemp("/tmp", ".rdgwlite-update-*.ipk")
	if err != nil {
		return finishOpenWrtUpdateFailure(status, err)
	}
	packagePath := packageFile.Name()
	defer os.Remove(packagePath)
	if err := packageFile.Chmod(0600); err != nil {
		packageFile.Close()
		return finishOpenWrtUpdateFailure(status, err)
	}
	if _, err := packageFile.Write(packageBytes); err != nil {
		packageFile.Close()
		return finishOpenWrtUpdateFailure(status, err)
	}
	if err := errors.Join(packageFile.Sync(), packageFile.Close()); err != nil {
		return finishOpenWrtUpdateFailure(status, err)
	}
	clear(packageBytes)
	status.Phase, status.Message = "installing", "Installing the verified RDGWLite package"
	_ = writeOpenWrtUpdateStatus(status)
	installCtx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	output, err := exec.CommandContext(installCtx, "/bin/opkg", "install", packagePath).CombinedOutput()
	if err != nil {
		message := strings.TrimSpace(string(output))
		if message == "" {
			message = err.Error()
		}
		return finishOpenWrtUpdateFailure(status, errors.New(truncateRunes(message, 1000)))
	}
	status.Phase, status.Message = "completed", "RDGWLite was updated successfully"
	_ = writeOpenWrtUpdateStatus(status)
	return nil
}

func releaseChecksum(contents []byte, name string) string {
	for _, line := range strings.Split(string(contents), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name && len(fields[0]) == 64 {
			if _, err := hex.DecodeString(fields[0]); err == nil {
				return strings.ToLower(fields[0])
			}
		}
	}
	return ""
}

func finishOpenWrtUpdateFailure(status openWrtUpdateStatus, err error) error {
	status.Phase, status.Message = "failed", truncateRunes(err.Error(), 1000)
	_ = writeOpenWrtUpdateStatus(status)
	return err
}

func readOpenWrtUpdateStatus() (openWrtUpdateStatus, error) {
	contents, err := os.ReadFile(openWrtStatusPath)
	if errors.Is(err, os.ErrNotExist) {
		return openWrtUpdateStatus{Phase: "idle"}, nil
	}
	if err != nil {
		return openWrtUpdateStatus{}, err
	}
	var status openWrtUpdateStatus
	if err := json.Unmarshal(contents, &status); err != nil {
		return openWrtUpdateStatus{}, errors.New("invalid online update status")
	}
	return status, nil
}

func writeOpenWrtUpdateStatus(status openWrtUpdateStatus) error {
	status.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	contents, err := json.Marshal(status)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp("/tmp", ".rdgwlite-update-status-*")
	if err != nil {
		return err
	}
	path := file.Name()
	defer os.Remove(path)
	if err := file.Chmod(0644); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(contents); err != nil {
		file.Close()
		return err
	}
	if err := errors.Join(file.Sync(), file.Close()); err != nil {
		return err
	}
	return os.Rename(path, openWrtStatusPath)
}

func parseUpdateTime(value string) time.Time {
	parsed, _ := time.Parse(time.RFC3339, value)
	return parsed
}

func truncateRunes(value string, limit int) string {
	runes := []rune(value)
	if len(runes) > limit {
		return string(runes[:limit]) + "…"
	}
	return value
}

func openOpenWrtStore(ctx context.Context) (*store, error) {
	state, key := env("STATE_DIR", ""), env("KEY_FILE", "")
	if err := ensureOpenWrtKey(key); err != nil {
		return nil, err
	}
	return openStore(ctx, state, key)
}
