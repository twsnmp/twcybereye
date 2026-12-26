package sshsensor

import (
	"bufio"
	"encoding/binary"
	"io"
	"strings"

	"github.com/twsnmp/twcybereye/internal/event"
	"golang.org/x/crypto/ssh"
)

const (
	maxFakeShellCommands = 50
	maxFakeShellLine     = 4096
)

func (s *Server) serveFakeShell(chans <-chan ssh.NewChannel, srcIP string, srcPort int, user, clientBanner, hassh string) {
	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "unknown channel type")
			continue
		}
		ch, requests, err := newChan.Accept()
		if err != nil {
			continue
		}
		go s.handleSessionChannel(ch, requests, srcIP, srcPort, user, clientBanner, hassh)
	}
}

func (s *Server) handleSessionChannel(ch ssh.Channel, requests <-chan *ssh.Request, srcIP string, srcPort int, user, clientBanner, hassh string) {
	defer ch.Close()

	for req := range requests {
		switch req.Type {
		case "pty-req", "window-change", "env":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "exec":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			cmd := parseExecPayload(req.Payload)
			if cmd != "" {
				s.emitCommandEvent(srcIP, srcPort, user, clientBanner, hassh, cmd)
				out, _ := simulateCommand(cmd)
				if out != "" {
					_, _ = io.WriteString(ch, out)
				}
			}
			_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
			return
		case "shell":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			s.runInteractiveFakeShell(ch, srcIP, srcPort, user, clientBanner, hassh)
			_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (s *Server) runInteractiveFakeShell(ch ssh.Channel, srcIP string, srcPort int, user, clientBanner, hassh string) {
	_, _ = io.WriteString(ch, "Welcome to Ubuntu 16.04.7 LTS (GNU/Linux 4.4.0-210-generic x86_64)\r\n")
	reader := bufio.NewReader(io.LimitReader(ch, maxFakeShellCommands*maxFakeShellLine))

	for range maxFakeShellCommands {
		_, _ = io.WriteString(ch, "root@server:~# ")
		line, err := reader.ReadString('\n')
		cmd := strings.TrimSpace(strings.TrimRight(line, "\r\n"))
		if cmd != "" {
			if len(cmd) > maxFakeShellLine {
				cmd = cmd[:maxFakeShellLine]
			}
			s.emitCommandEvent(srcIP, srcPort, user, clientBanner, hassh, cmd)
			out, quit := simulateCommand(cmd)
			if out != "" {
				_, _ = io.WriteString(ch, out)
			}
			if quit {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) emitCommandEvent(srcIP string, srcPort int, user, clientBanner, hassh, cmd string) {
	if s.opts.Emit == nil {
		return
	}
	ev := event.New("ssh", s.dstPort, srcIP, srcPort)
	ev.Engine = "honeypot"
	ev.Action = "detect"
	ev.Severity = "high"
	ev.RuleID = "ssh-fake-shell-cmd"
	ev.RuleTitle = "SSH Fake-Shell Command Captured"
	ev.Tags = []string{"honeypot", "ssh", "execution"}
	ev.Detail = map[string]any{
		"username":      user,
		"client_banner": clientBanner,
		"command":       cmd,
	}
	if hassh != "" {
		ev.Detail["hassh"] = hassh
	}
	s.opts.Emit(ev)
}

func parseExecPayload(payload []byte) string {
	if len(payload) < 4 {
		return ""
	}
	l := int(binary.BigEndian.Uint32(payload[:4]))
	if l <= 0 || 4+l > len(payload) {
		return ""
	}
	cmd := strings.TrimSpace(string(payload[4 : 4+l]))
	if len(cmd) > maxFakeShellLine {
		cmd = cmd[:maxFakeShellLine]
	}
	return cmd
}

// simulateCommand returns purely static in-memory shell output. NEVER executes OS commands.
func simulateCommand(cmd string) (string, bool) {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return "", false
	}
	switch fields[0] {
	case "exit", "logout", "quit":
		return "logout\r\n", true
	case "id":
		return "uid=0(root) gid=0(root) groups=0(root)\r\n", false
	case "whoami":
		return "root\r\n", false
	case "pwd":
		return "/root\r\n", false
	case "uname":
		return "Linux server 4.4.0-210-generic #242-Ubuntu SMP x86_64 GNU/Linux\r\n", false
	case "ls":
		return "backup.tar.gz  notes.txt\r\n", false
	case "cat":
		if len(fields) > 1 && strings.Contains(fields[1], "passwd") {
			return "root:x:0:0:root:/root:/bin/bash\r\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\r\n", false
		}
		return "cat: permission denied\r\n", false
	case "wget", "curl", "tftp":
		return "Connecting... done.\r\n", false
	case "chmod", "cd", "export", "unset", "rm", "mkdir":
		return "", false
	case "echo":
		return strings.TrimSpace(strings.TrimPrefix(cmd, "echo")) + "\r\n", false
	default:
		return "bash: " + fields[0] + ": command not found\r\n", false
	}
}
