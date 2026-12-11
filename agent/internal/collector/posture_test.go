package collector

import (
	"errors"
	"testing"
)

func TestCollectPostureParsesFirewallSSHAndAutoUpdates(t *testing.T) {
	files := map[string]string{
		"/etc/ssh/sshd_config.d/10-hardening.conf": "# drop-in overrides main\nPasswordAuthentication no\n",
		"/etc/ssh/sshd_config":                     "PermitRootLogin yes\nPasswordAuthentication yes\nMatch User deploy\n  PermitRootLogin no\n",
		"/etc/apt/apt.conf.d/20auto-upgrades":      "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n",
	}
	env := Env{
		ReadFile: func(p string) ([]byte, error) {
			if s, ok := files[p]; ok {
				return []byte(s), nil
			}
			return nil, errors.New("not found")
		},
		Exists: func(p string) bool { _, ok := files[p]; return ok },
		Glob: func(pattern string) ([]string, error) {
			if pattern == "/etc/ssh/sshd_config.d/*.conf" {
				return []string{"/etc/ssh/sshd_config.d/10-hardening.conf"}, nil
			}
			return nil, nil
		},
		LookPath: func(name string) (string, error) {
			if name == "ufw" {
				return "/usr/sbin/ufw", nil
			}
			return "", errors.New("missing")
		},
		Run: func(name string, args ...string) ([]byte, error) {
			if name == "ufw" {
				return []byte("Status: inactive\n"), nil
			}
			return nil, errors.New("unexpected")
		},
	}
	r := &HostReport{}
	collectPosture(env, r)
	if r.Posture == nil {
		t.Fatal("expected posture")
	}
	if r.Posture.Firewall != "off" || r.Posture.FirewallTool != "ufw" {
		t.Fatalf("unexpected firewall: %+v", r.Posture)
	}
	if r.Posture.SSHPasswordAuth != "no" {
		t.Fatalf("expected drop-in PasswordAuthentication=no to win, got %q", r.Posture.SSHPasswordAuth)
	}
	if r.Posture.SSHPermitRoot != "yes" {
		t.Fatalf("expected PermitRootLogin=yes (ignoring Match block), got %q", r.Posture.SSHPermitRoot)
	}
	if r.Posture.AutoUpdates != "on" {
		t.Fatalf("expected auto_updates=on, got %q", r.Posture.AutoUpdates)
	}
}
