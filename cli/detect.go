package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// What tells us an AI coding agent asked for credentials. Env vars are what
// agents set in the commands they run: markers only say an agent is present,
// session variables also say which agent conversation is responsible.
// Executables are agents' binary names, which we look for among our ancestor
// processes, either as the executable itself or as the script an interpreter
// is running. None of this is tamper-proof; it catches agents that aren't
// trying to hide.
var knownAgents = []struct {
	name              string
	markers, sessions []string
	executables       []string
}{
	{"amp", nil, []string{"AMP_CURRENT_THREAD_ID", "AMP_THREAD_ID", "AMP_SESSION_ID"}, []string{"amp"}},
	{"claude-code", []string{"CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"}, []string{"CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_REMOTE_SESSION_ID", "CLAUDE_CODE_BRIDGE_SESSION_ID"}, []string{"claude", "claude.exe"}}, // npm installs a native claude.exe
	{"codex", []string{"CODEX_SANDBOX"}, []string{"CODEX_THREAD_ID"}, []string{"codex"}},
	{"cursor", nil, nil, []string{"cursor-agent"}},
	{"goose", nil, []string{"GOOSE_SESSION_ID"}, []string{"goose"}},
	{"aider", nil, nil, []string{"aider"}},
	{"opencode", nil, nil, []string{"opencode"}},
}

// requestContext is what we tell the IdP about a credential request. Its JSON
// encoding is also the cache key and the AEAD associated data, so credentials
// minted for one agent session are never handed to another, nor to the
// engineer working directly.
type requestContext struct {
	Agent         string `json:"agent,omitempty"`         // empty when no agent was detected
	AgentEvidence string `json:"agentEvidence,omitempty"` // "env", "process-path", "process-argv" or "process-name"
	AgentSession  string `json:"agentSession,omitempty"`
	RoleArn       string `json:"roleArn"`
}

func detect(roleArn string) requestContext {
	c := requestContext{RoleArn: roleArn}

	// Environment variables come first, as they can also name the session.
	for _, agent := range knownAgents {
		for _, name := range agent.sessions {
			if session := os.Getenv(name); session != "" {
				c.Agent, c.AgentEvidence, c.AgentSession = agent.name, "env", session
				return c
			}
		}
		for _, name := range agent.markers {
			if os.Getenv(name) != "" {
				c.Agent, c.AgentEvidence = agent.name, "env"
				return c
			}
		}
	}

	// Then our ancestors, nearest first, up to (not including) launchd. We
	// prefer the executable's path, which the kernel reports. If that's an
	// interpreter, such as node for npm-installed Claude Code, we look at its
	// argv instead, which is weaker: a process can rewrite its own argv (as
	// node does for process.title). The process name is weaker still: it's
	// truncated to 16 characters and a process can change it, so we only use
	// it when we can't read the path.
	for pid := os.Getppid(); pid > 1; {
		info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if err != nil {
			break
		}
		names, evidence := []string{unix.ByteSliceToString(info.Proc.P_comm[:])}, "process-name"
		if path := executablePath(pid); path != "" {
			names, evidence = []string{filepath.Base(path)}, "process-path"
			if isInterpreter(names[0]) {
				names, evidence = interpreterArgs(pid), "process-argv"
			}
		}
		for _, name := range names {
			if agent := agentFor(name); agent != "" {
				c.Agent, c.AgentEvidence = agent, evidence
				return c
			}
		}
		pid = int(info.Eproc.Ppid)
	}
	return c
}

func agentFor(executable string) string {
	for _, agent := range knownAgents {
		if slices.Contains(agent.executables, executable) {
			return agent.name
		}
	}
	return ""
}

func isInterpreter(executable string) bool {
	return slices.Contains([]string{"node", "bun", "deno"}, executable) || strings.HasPrefix(executable, "python")
}

// interpreterArgs returns the basenames of argv[0] and of the first argument
// after it that isn't a flag. For `node /usr/local/bin/claude` the latter is
// "claude"; once Claude Code sets process.title, node rewrites argv so that
// argv[0] is "claude".
func interpreterArgs(pid int) []string {
	// kern.procargs2 is argc (int32), the executable path, NUL padding, then
	// argc NUL-terminated arguments (and then the environment).
	buf, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(buf) < 4 {
		return nil
	}
	argc := int(binary.LittleEndian.Uint32(buf))
	_, rest, _ := bytes.Cut(buf[4:], []byte{0})
	args := strings.Split(string(bytes.TrimLeft(rest, "\x00")), "\x00")
	args = args[:min(argc, len(args))]
	if len(args) == 0 {
		return nil
	}
	names := []string{filepath.Base(args[0])}
	for _, arg := range args[1:] {
		if !strings.HasPrefix(arg, "-") {
			return append(names, filepath.Base(arg))
		}
	}
	return names
}
