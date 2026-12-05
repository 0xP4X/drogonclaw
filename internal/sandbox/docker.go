package sandbox

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/0xP4X/drogonclaw-go/internal/core"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"
	"github.com/docker/docker/pkg/stdcopy"
)

const (
	containerImage = "kalilinux/kali-rolling"
	containerName  = "drogonclaw-sandbox"
	defaultWorkDir = "/workspace"
)

// commandTimeout caps how long a single command may run. Most pentest commands
// complete in seconds; reconnaissance sweeps may need a couple of minutes. The
// parent context (mission timeout) still applies as an upper bound.
const commandTimeout = 5 * time.Minute

// Docker wraps the Docker SDK for sandboxed command execution.
type Docker struct {
	cli         *client.Client
	containerID string
	currentCwd  string
	hostWorkDir string
	nativeMode  bool
}

// New creates a Docker sandbox client. It never silently downgrades to native
// host execution: if the Docker client cannot be constructed, Initialize with
// native=false returns a hard error instead of running commands on the host.
func New() (*Docker, error) {
	cli, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	if err != nil {
		return &Docker{currentCwd: defaultWorkDir}, fmt.Errorf("docker client unavailable: %w", err)
	}
	return &Docker{cli: cli, currentCwd: defaultWorkDir}, nil
}

// IsNativeMode returns whether the sandbox is running in native mode (host OS) vs Docker.
func (d *Docker) IsNativeMode() bool {
	return d.nativeMode
}

// RuntimeLabel returns a human-readable label for the current execution environment.
func (d *Docker) RuntimeLabel() string {
	if d == nil {
		return "unavailable"
	}
	if d.nativeMode {
		return "native host"
	}
	return "Docker sandbox"
}

// IsReady reports whether Execute can run commands in the selected runtime.
func (d *Docker) IsReady() bool {
	if d == nil {
		return false
	}
	return d.nativeMode || d.containerID != ""
}

// Initialize ensures the Kali container is running.
func (d *Docker) Initialize(ctx context.Context, native bool) error {
	d.nativeMode = native
	if native {
		d.currentCwd, _ = os.Getwd()
		d.hostWorkDir = d.currentCwd
		fmt.Println("  ! NATIVE MODE: commands run directly on host OS")
		return nil
	}

	// Ensure Docker daemon is alive
	if d.cli == nil {
		return fmt.Errorf("docker client unavailable")
	}
	if _, err := d.cli.Ping(ctx); err != nil {
		return fmt.Errorf("docker daemon not reachable: %w", err)
	}

	// Ensure workspace dir exists for volume mount
	workDir := filepath.Join("data", "sandbox")
	_ = os.MkdirAll(workDir, 0755)
	absWorkDir, _ := filepath.Abs(workDir)
	if resolved, err := filepath.EvalSymlinks(absWorkDir); err == nil {
		absWorkDir = resolved
	}
	d.hostWorkDir = absWorkDir

	// Try to find existing container
	inspect, err := d.cli.ContainerInspect(ctx, containerName)
	if err == nil {
		if !inspect.State.Running {
			if err := d.cli.ContainerStart(ctx, inspect.ID, container.StartOptions{}); err != nil {
				return fmt.Errorf("failed to start existing container: %w", err)
			}
		}
		d.containerID = inspect.ID
		core.RegisterDocker(d.containerID)
		return nil
	}

	// Pull image if needed
	fmt.Printf("  · Pulling %s (first run only)...\n", containerImage)
	reader, err := d.cli.ImagePull(ctx, containerImage, image.PullOptions{})
	if err != nil {
		return fmt.Errorf("image pull failed: %w", err)
	}
	defer reader.Close()
	io.Copy(io.Discard, reader)

	// Create persistent container
	resp, err := d.cli.ContainerCreate(ctx, &container.Config{
		Image:      containerImage,
		Cmd:        []string{"tail", "-f", "/dev/null"},
		WorkingDir: defaultWorkDir,
		Env:        []string{"DEBIAN_FRONTEND=noninteractive", "TERM=xterm-256color"},
	}, &container.HostConfig{
		Binds:      []string{absWorkDir + ":/workspace:rw"},
		AutoRemove: false,
		// NET_RAW  — required for raw socket tools: scapy, ping -p, tcpdump, nmap -sS
		// NET_ADMIN — required for interface manipulation, iptables, iproute2 inside container
		CapAdd:     []string{"NET_RAW", "NET_ADMIN"},
		ExtraHosts: []string{"host.docker.internal:host-gateway"},
	}, nil, nil, containerName)
	if err != nil {
		return fmt.Errorf("container create failed: %w", err)
	}

	if err := d.cli.ContainerStart(ctx, resp.ID, container.StartOptions{}); err != nil {
		return fmt.Errorf("container start failed: %w", err)
	}
	d.containerID = resp.ID
	core.RegisterDocker(d.containerID)

	// The bare Kali image has nothing installed. We must provision essential tools on boot.
	fmt.Printf("  · Provisioning advanced Kali toolset in sandbox (nmap, sqlmap, metasploit, etc)...\n")

	// Check if already provisioned
	out, _ := d.Execute(ctx, "which sqlmap")
	if !strings.Contains(out, "/usr/bin/sqlmap") {
		_, _ = d.Execute(ctx, "apt-get update && apt-get install -y iputils-ping nmap dnsutils curl wget sqlmap metasploit-framework gobuster ffuf nuclei netexec httpx-toolkit impacket-scripts python3-impacket john hashcat seclists subfinder whatweb wpscan checksec steghide foremost bettercap hostapd mdk4 evil-winrm chisel awscli theharvester bloodhound-python python3-pwntools")
	}

	// Coding/CTF work needs compilers, debuggers, and binary tooling. Install
	// these separately so a missing optional scanner cannot block a working
	// build-and-debug environment.
	out, _ = d.Execute(ctx, "command -v gcc >/dev/null 2>&1 && echo present || echo missing")
	if strings.Contains(out, "missing") {
		fmt.Printf("  · Provisioning compiler/debugger toolchain in sandbox...\n")
		_, _ = d.Execute(ctx, "apt-get update && apt-get install -y --no-install-recommends build-essential gdb file xxd binutils strace ltrace git jq ripgrep socat netcat-openbsd patchelf")
	}
	out, _ = d.Execute(ctx, "command -v pip3 >/dev/null 2>&1 && echo present || echo missing")
	if strings.Contains(out, "missing") {
		fmt.Printf("  · Provisioning Python analysis tooling in sandbox...\n")
		_, _ = d.Execute(ctx, "apt-get install -y --no-install-recommends python3-pip python3-dev binwalk libc6-dbg")
	}
	out, _ = d.Execute(ctx, "command -v afl-fuzz >/dev/null 2>&1 && echo present || echo missing")
	if strings.Contains(out, "missing") {
		fmt.Printf("  · Provisioning reverse-engineering/fuzzing tooling in sandbox...\n")
		_, _ = d.Execute(ctx, "apt-get install -y --no-install-recommends afl++ clang llvm lld radare2 nasm qemu-user cmake")
	}

	return nil
}

// Execute runs a shell command in the sandbox and returns combined output.
// Destructive commands suspend execution for human approval unless the caller
// re-enters with an approval token (see core.WithApproval).
func (d *Docker) Execute(ctx context.Context, command string) (string, error) {
	return d.ExecuteWithTimeout(ctx, command, commandTimeout)
}

// ExecuteWithTimeout is Execute with a per-call deadline. Coding-agent work
// (compiling, fuzzing, running an exploit) often needs longer than a scanner
// probe; callers can pass 0 for the default.
func (d *Docker) ExecuteWithTimeout(ctx context.Context, command string, timeout time.Duration) (string, error) {
	if timeout <= 0 {
		timeout = commandTimeout
	}
	if isDangerous(command) && !core.ApprovalGranted(ctx) {
		return core.GlobalHitL.RequestApproval() + fmt.Sprintf(" | Command: %s", command), nil
	}
	if d.nativeMode {
		return d.executeNativeTimeout(ctx, command, timeout)
	}
	return d.executeDockerTimeout(ctx, command, timeout)
}

func (d *Docker) executeDocker(ctx context.Context, command string) (string, error) {
	return d.executeDockerTimeout(ctx, command, commandTimeout)
}

func (d *Docker) executeDockerTimeout(ctx context.Context, command string, timeout time.Duration) (string, error) {
	if d.containerID == "" {
		return "", fmt.Errorf("sandbox not initialized — call Initialize() first")
	}

	// A bare `cd dir` is the only command we intercept so the tracked CWD can
	// follow it. Compound commands (cd x && ...), pipes, redirects, and
	// substitutions must run in bash untouched — intercepting them used to
	// silently skip the actual work and corrupt the tracked path.
	if dir, ok := parseSimpleCd(command); ok {
		target := d.resolveCwd(dir)
		if out, err := d.executeDockerTimeout(ctx, "test -d "+shellQuote(target)+" && pwd", timeout); err != nil {
			if strings.TrimSpace(out) != "" {
				return out, fmt.Errorf("cd failed: %v", err)
			}
			return "", fmt.Errorf("cd: no such directory: %s", target)
		}
		d.currentCwd = target
		return fmt.Sprintf("Changed directory to %s", target), nil
	}

	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	execResp, err := d.cli.ContainerExecCreate(execCtx, d.containerID, container.ExecOptions{
		AttachStdout: true,
		AttachStderr: true,
		WorkingDir:   d.currentCwd,
		Cmd:          []string{"/bin/bash", "-c", command},
		Env:          []string{"DEBIAN_FRONTEND=noninteractive", "TERM=xterm-256color", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
	})
	if err != nil {
		return "", fmt.Errorf("exec create failed: %w", err)
	}

	attach, err := d.cli.ContainerExecAttach(execCtx, execResp.ID, container.ExecAttachOptions{})
	if err != nil {
		return "", fmt.Errorf("exec attach failed: %w", err)
	}
	defer attach.Close()

	// Ensure we unblock StdCopy if context expires
	doneCh := make(chan struct{})
	go func() {
		select {
		case <-execCtx.Done():
			attach.Close()
		case <-doneCh:
		}
	}()

	var stdout, stderr bytes.Buffer
	// stdcopy.StdCopy demultiplexes Docker's multiplexed stream (Tty:false)
	if _, err := stdcopy.StdCopy(&stdout, &stderr, attach.Reader); err != nil && err != io.EOF {
		close(doneCh)
		return "", fmt.Errorf("output read failed (context expired?): %w", err)
	}
	close(doneCh)

	out := stdout.String()
	if stderr.Len() > 0 {
		out += "\n[stderr]\n" + stderr.String()
	}
	if out == "" {
		out = "(command produced no output)"
	}
	out = strings.TrimRight(out, "\n")
	inspect, err := d.cli.ContainerExecInspect(execCtx, execResp.ID)
	if err != nil {
		return out, fmt.Errorf("inspect command exit status: %w", err)
	}
	if inspect.ExitCode != 0 {
		return out, fmt.Errorf("command exited with status %d", inspect.ExitCode)
	}
	return out, nil
}

func (d *Docker) executeNative(ctx context.Context, command string) (string, error) {
	return d.executeNativeTimeout(ctx, command, commandTimeout)
}

func (d *Docker) executeNativeTimeout(ctx context.Context, command string, timeout time.Duration) (string, error) {
	if dir, ok := parseSimpleCd(command); ok {
		target := d.resolveCwd(dir)
		info, err := os.Stat(target)
		if err != nil {
			return "", fmt.Errorf("cd: %v", err)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("cd: not a directory: %s", target)
		}
		d.currentCwd = target
		return fmt.Sprintf("Changed directory to %s", target), nil
	}

	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(execCtx, "/bin/bash", "-c", command)
	cmd.Dir = d.currentCwd
	out, err := cmd.CombinedOutput()
	result := strings.TrimRight(string(out), "\n")
	if err != nil {
		return result, fmt.Errorf("command failed: %w", err)
	}
	return result, nil
}

// parseSimpleCd recognizes only a standalone `cd DIR` command. Anything with
// shell metacharacters is left to bash so the whole compound command executes.
func parseSimpleCd(command string) (string, bool) {
	s := strings.TrimSpace(command)
	if !strings.HasPrefix(s, "cd ") {
		return "", false
	}
	dir := strings.TrimSpace(s[3:])
	if dir == "" || dir == "-" {
		return "", false
	}
	if strings.ContainsAny(dir, "&|;><\n\r`$") {
		return "", false
	}
	if len(dir) >= 2 && ((dir[0] == '"' && dir[len(dir)-1] == '"') || (dir[0] == '\'' && dir[len(dir)-1] == '\'')) {
		dir = dir[1 : len(dir)-1]
	}
	if dir == "" {
		return "", false
	}
	return dir, true
}

func (d *Docker) resolveCwd(dir string) string {
	if dir == "~" || strings.HasPrefix(dir, "~/") {
		home := "/root"
		if d.nativeMode {
			if h, err := os.UserHomeDir(); err == nil && h != "" {
				home = h
			}
		}
		dir = home + strings.TrimPrefix(dir, "~")
	}
	if filepath.IsAbs(dir) {
		return filepath.Clean(dir)
	}
	return filepath.Clean(filepath.Join(d.currentCwd, dir))
}

// GetContainerIP returns the Docker bridge network IP of the sandbox container.
// This is the address targets must connect back to for reverse shells and tunnels.
// Falls back to the host's outbound IP if running in native mode or if Docker inspection fails.
func (d *Docker) GetContainerIP(ctx context.Context) string {
	if d.nativeMode || d.containerID == "" {
		// Native mode: use the host's primary outbound IP
		if ip := getHostOutboundIP(); ip != "" {
			return ip
		}
		return "127.0.0.1"
	}

	inspect, err := d.cli.ContainerInspect(ctx, d.containerID)
	if err != nil {
		return getHostOutboundIP()
	}

	// Prefer the bridge network IP
	for _, net := range inspect.NetworkSettings.Networks {
		if net.IPAddress != "" {
			return net.IPAddress
		}
	}

	return getHostOutboundIP()
}

// getHostOutboundIP discovers the host's primary outbound IP by opening a UDP "connection"
// (no packets are sent) to a public address and reading the local IP assigned to that route.
func getHostOutboundIP() string {
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return ""
	}
	defer conn.Close()
	localAddr := conn.LocalAddr().(*net.UDPAddr)
	return localAddr.IP.String()
}

// Stop gracefully shuts down the container.
func (d *Docker) Stop(ctx context.Context) {
	if d.containerID != "" && !d.nativeMode {
		timeout := 5
		_ = d.cli.ContainerStop(ctx, d.containerID, container.StopOptions{Timeout: &timeout})
	}
}

// CopyFile copies a file from the sandbox container to a local destination path.
// In native mode, it copies from the local filesystem directly.
func (d *Docker) CopyFile(ctx context.Context, remotePath, localDest string) (int64, error) {
	if d.nativeMode {
		// In native mode remotePath is already on the host filesystem
		src := remotePath
		if !filepath.IsAbs(src) {
			src = filepath.Join(d.currentCwd, src)
		}
		in, err := os.Open(src)
		if err != nil {
			return 0, fmt.Errorf("open source: %w", err)
		}
		defer in.Close()
		out, err := os.Create(localDest)
		if err != nil {
			return 0, fmt.Errorf("create dest: %w", err)
		}
		defer out.Close()
		return io.Copy(out, in)
	}

	if d.containerID == "" {
		return 0, fmt.Errorf("sandbox not initialized")
	}

	// Use docker cp via exec since the SDK's CopyFromContainer needs tar extraction
	cmd := exec.CommandContext(ctx, "docker", "cp",
		fmt.Sprintf("%s:%s", d.containerID, remotePath),
		localDest,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return 0, fmt.Errorf("docker cp failed: %w — %s", err, string(out))
	}

	fi, err := os.Stat(localDest)
	if err != nil {
		return 0, nil
	}
	return fi.Size(), nil
}

// dangerousPatterns is the blocklist checked before every Execute call.
var dangerousPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)rm\s+-[a-z]*r[a-z]*f`),          // rm -rf
	regexp.MustCompile(`(?i)rm\s+-[a-z]*f[a-z]*r`),          // rm -fr
	regexp.MustCompile(`(?i):\(\)\s*\{`),                    // fork bomb
	regexp.MustCompile(`(?i)mkfs`),                          // format filesystem
	regexp.MustCompile(`(?i)dd\s+if=`),                      // dd overwrite
	regexp.MustCompile(`(?i)DROP\s+(TABLE|DATABASE)`),       // SQL destructive
	regexp.MustCompile(`(?i)shutdown`),                      // shutdown
	regexp.MustCompile(`(?i)reboot`),                        // reboot
	regexp.MustCompile(`(?i)halt`),                          // halt
	regexp.MustCompile(`(?i)masscan.*--rate\s*[5-9]\d{4,}`), // masscan >50k/s
}

// isDangerous returns true if the command matches a destructive pattern.
func isDangerous(cmd string) bool {
	for _, p := range dangerousPatterns {
		if p.MatchString(cmd) {
			return true
		}
	}
	return false
}

func shellQuote(s string) string {
	return strings.ReplaceAll(s, "'", "'\\''")
}

// HostPath maps a path visible to the agent onto the host filesystem. It lets
// host-side helpers (CTF triage, artifact inventory) operate on files that live
// in the sandbox's bind-mounted workspace. It returns "" for paths outside the
// workspace, which the caller must surface as an explicit error.
func (d *Docker) HostPath(path string) string {
	if d == nil {
		return ""
	}
	p := filepath.Clean(path)
	if !filepath.IsAbs(p) {
		p = filepath.Join(d.currentCwd, p)
		p = filepath.Clean(p)
	}
	if d.nativeMode {
		return p
	}
	if d.hostWorkDir == "" {
		return ""
	}
	if p == defaultWorkDir {
		return d.hostWorkDir
	}
	prefix := defaultWorkDir + "/"
	if !strings.HasPrefix(p, prefix) {
		return ""
	}
	mapped := filepath.Join(d.hostWorkDir, strings.TrimPrefix(p, prefix))
	resolved, err := filepath.EvalSymlinks(mapped)
	if err != nil {
		if !os.IsNotExist(err) {
			return ""
		}
		parent, perr := filepath.EvalSymlinks(filepath.Dir(mapped))
		if perr != nil {
			if os.IsNotExist(perr) {
				return mapped
			}
			return ""
		}
		resolved = filepath.Join(parent, filepath.Base(mapped))
	}
	rel, err := filepath.Rel(d.hostWorkDir, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return ""
	}
	return resolved
}

// HostGateway returns the Docker bridge gateway address, which is how a
// container reaches services bound on the host (for example a locally launched
// CTF web server). Empty when unavailable.
func (d *Docker) HostGateway(ctx context.Context) string {
	if d == nil || d.nativeMode || d.containerID == "" || d.cli == nil {
		return ""
	}
	inspect, err := d.cli.ContainerInspect(ctx, d.containerID)
	if err != nil {
		return ""
	}
	for _, net := range inspect.NetworkSettings.Networks {
		if net.Gateway != "" {
			return net.Gateway
		}
	}
	return ""
}

// ReadFile returns a file's exact content from the active runtime. Docker mode
// uses base64 transport so line endings and trailing newlines are preserved.
func (d *Docker) ReadFile(ctx context.Context, remotePath string) (string, error) {
	if d.nativeMode {
		src := remotePath
		if !filepath.IsAbs(src) {
			src = filepath.Join(d.currentCwd, src)
		}
		b, err := os.ReadFile(src)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}

	if d.containerID == "" {
		return "", fmt.Errorf("sandbox not initialized")
	}

	remotePath = filepath.Clean(remotePath)
	if strings.Contains(remotePath, "..") {
		return "", fmt.Errorf("invalid source path: path traversal detected")
	}

	out, err := d.executeDocker(ctx, fmt.Sprintf("base64 -w0 -- '%s'", shellQuote(remotePath)))
	if err != nil {
		return "", err
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil {
		return "", fmt.Errorf("failed to decode file content: %w", err)
	}
	return string(decoded), nil
}

// WriteFile writes string content directly to a file inside the sandbox container
// by echoing a base64 encoded string and decoding it inside the container.
func (d *Docker) WriteFile(ctx context.Context, remoteDest, content string) error {
	if d.nativeMode {
		dest := remoteDest
		if !filepath.IsAbs(dest) {
			dest = filepath.Join(d.currentCwd, dest)
		}
		return os.WriteFile(dest, []byte(content), 0644)
	}

	if d.containerID == "" {
		return fmt.Errorf("sandbox not initialized")
	}

	remoteDest = filepath.Clean(remoteDest)
	if strings.Contains(remoteDest, "..") {
		return fmt.Errorf("invalid destination path: path traversal detected")
	}

	b64 := base64.StdEncoding.EncodeToString([]byte(content))

	cmd := fmt.Sprintf("mkdir -p \"$(dirname '%s')\" && echo '%s' | base64 -d > '%s'", shellQuote(remoteDest), shellQuote(b64), shellQuote(remoteDest))

	out, err := d.executeDocker(ctx, cmd)
	if err != nil {
		return fmt.Errorf("failed to write file to sandbox: %w. Output: %s", err, out)
	}
	return nil
}
