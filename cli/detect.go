package main

import (
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
)

// What tells us an AI coding agent asked for credentials. Env vars are what
// agents set in the commands they run: markers only say an agent is present,
// session variables also say which agent conversation is responsible.
// Executables are agents' binary names, which we look for among our ancestor
// processes. None of this is tamper-proof; it catches agents that aren't
// trying to hide.
var knownAgents = []struct {
	name              string
	markers, sessions []string
	executables       []string
}{
	{"amp", nil, []string{"AMP_CURRENT_THREAD_ID", "AMP_THREAD_ID", "AMP_SESSION_ID"}, []string{"amp"}},
	{"claude-code", []string{"CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"}, []string{"CLAUDE_CODE_SESSION_ID", "CLAUDE_CODE_REMOTE_SESSION_ID", "CLAUDE_CODE_BRIDGE_SESSION_ID"}, []string{"claude"}},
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
	AgentEvidence string `json:"agentEvidence,omitempty"` // "env", "process-path" or "process-name"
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
	// prefer the executable's path, which the kernel reports. The process name
	// is weaker evidence: it's truncated to 16 characters and a process can
	// change it, so we only use it when we can't read the path.
	for pid := os.Getppid(); pid > 1; {
		info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
		if err != nil {
			break
		}
		executable, evidence := unix.ByteSliceToString(info.Proc.P_comm[:]), "process-name"
		if path := executablePath(pid); path != "" {
			executable, evidence = filepath.Base(path), "process-path"
		}
		for _, agent := range knownAgents {
			if slices.Contains(agent.executables, executable) {
				c.Agent, c.AgentEvidence = agent.name, evidence
				return c
			}
		}
		pid = int(info.Eproc.Ppid)
	}
	return c
}
