package collector

import (
	"bufio"
	"path/filepath"
	"sort"
	"strings"
)

// HostPosture erfasst lesbare Sicherheits-Grundlagen eines Linux-Hosts (Firewall, SSH-Härtung, automatische Updates).
type HostPosture struct {
	Firewall        string `json:"firewall,omitempty"`          // on | off | unknown
	FirewallTool    string `json:"firewall_tool,omitempty"`     // ufw | firewalld | nftables | iptables
	SSHPermitRoot   string `json:"ssh_permit_root,omitempty"`   // yes | prohibit-password | no
	SSHPasswordAuth string `json:"ssh_password_auth,omitempty"` // yes | no
	AutoUpdates     string `json:"auto_updates,omitempty"`      // on | off | unknown
}

func collectPosture(env Env, r *HostReport) {
	p := &HostPosture{
		Firewall:    "unknown",
		AutoUpdates: "unknown",
	}
	collectFirewall(env, p)
	collectSSHPosture(env, p)
	collectAutoUpdates(env, p)
	r.Posture = p
}

func collectFirewall(env Env, p *HostPosture) {
	if lookPath(env, "ufw") {
		if out, err := env.Run("ufw", "status"); err == nil {
			s := strings.ToLower(string(out))
			p.FirewallTool = "ufw"
			if strings.Contains(s, "status: active") {
				p.Firewall = "on"
				return
			}
			if strings.Contains(s, "status: inactive") {
				p.Firewall = "off"
				return
			}
		}
	}
	if lookPath(env, "firewall-cmd") {
		p.FirewallTool = "firewalld"
		if out, err := env.Run("firewall-cmd", "--state"); err == nil && strings.TrimSpace(string(out)) == "running" {
			p.Firewall = "on"
			return
		}
		p.Firewall = "off"
		return
	}
	if lookPath(env, "nft") {
		if out, err := env.Run("nft", "list", "ruleset"); err == nil {
			p.FirewallTool = "nftables"
			if strings.Contains(string(out), "chain ") {
				p.Firewall = "on"
			} else {
				p.Firewall = "off"
			}
			return
		}
	}
}

func collectSSHPosture(env Env, p *HostPosture) {
	var files []string
	if env.Glob != nil {
		if drops, err := env.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
			sort.Strings(drops)
			files = append(files, drops...)
		}
	}
	if env.Exists("/etc/ssh/sshd_config") {
		files = append(files, "/etc/ssh/sshd_config")
	}
	if len(files) == 0 {
		return
	}
	// OpenSSH: first obtained value for each parameter wins.
	var permitRoot, passAuth string
	for _, f := range files {
		data, err := env.ReadFile(f)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(string(data)))
		inMatch := false
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			key := strings.ToLower(fields[0])
			if key == "match" {
				inMatch = true
				continue
			}
			if inMatch {
				continue
			}
			val := strings.ToLower(fields[1])
			switch key {
			case "permitrootlogin":
				if permitRoot == "" {
					if val == "without-password" {
						val = "prohibit-password"
					}
					permitRoot = val
				}
			case "passwordauthentication":
				if passAuth == "" {
					passAuth = val
				}
			}
		}
	}
	if permitRoot != "" {
		p.SSHPermitRoot = permitRoot
	}
	if passAuth != "" {
		p.SSHPasswordAuth = passAuth
	}
}

func collectAutoUpdates(env Env, p *HostPosture) {
	// Debian / Ubuntu: /etc/apt/apt.conf.d/20auto-upgrades
	if env.Exists("/etc/apt/apt.conf.d/20auto-upgrades") {
		if data, err := env.ReadFile("/etc/apt/apt.conf.d/20auto-upgrades"); err == nil {
			text := string(data)
			if strings.Contains(text, `Unattended-Upgrade "1"`) || strings.Contains(text, `Unattended-Upgrade "true"`) {
				p.AutoUpdates = "on"
				return
			}
			p.AutoUpdates = "off"
			return
		}
	}
	// Check other apt.conf.d drop-ins if present
	if env.Glob != nil {
		if files, err := env.Glob("/etc/apt/apt.conf.d/*"); err == nil && len(files) > 0 {
			for _, f := range files {
				if filepath.Base(f) == "20auto-upgrades" {
					continue
				}
				if data, err := env.ReadFile(f); err == nil {
					if strings.Contains(string(data), `Unattended-Upgrade "1"`) {
						p.AutoUpdates = "on"
						return
					}
				}
			}
			if lookPath(env, "dpkg-query") {
				p.AutoUpdates = "off"
				return
			}
		}
	}
	// RHEL / Fedora: dnf-automatic.timer
	if lookPath(env, "systemctl") && lookPath(env, "rpm") {
		if out, err := env.Run("systemctl", "is-enabled", "dnf-automatic.timer"); err == nil && strings.TrimSpace(string(out)) == "enabled" {
			p.AutoUpdates = "on"
			return
		}
		p.AutoUpdates = "off"
	}
}
