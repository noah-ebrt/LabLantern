package collector

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Hardware und Firmware (ab 0.22): nur Fakten, der Master bewertet. Updates sind Treiber und Firmware, die die
// Plattform selbst anbietet (Windows Update, fwupd). Ohne Quelle bleibt UpdatesSource leer: nicht geprüft, nicht "keine".
type Hardware struct {
	Vendor        string            `json:"vendor,omitempty"`
	Model         string            `json:"model,omitempty"`
	Virtual       bool              `json:"virtual,omitempty"`
	BIOSVendor    string            `json:"bios_vendor,omitempty"`
	BIOSVersion   string            `json:"bios_version,omitempty"`
	BIOSDate      string            `json:"bios_date,omitempty"` // JJJJ-MM-TT
	CPU           string            `json:"cpu,omitempty"`
	CPUThreads    int               `json:"cpu_threads,omitempty"`
	MemoryBytes   int64             `json:"memory_bytes,omitempty"`
	GPUs          []GPU             `json:"gpus,omitempty"`
	CPUFlaws      map[string]string `json:"cpu_flaws,omitempty"` // Linux: /sys/devices/system/cpu/vulnerabilities
	Updates       []DriverUpdate    `json:"updates"`
	UpdatesSource string            `json:"updates_source,omitempty"` // "windows-update" oder "fwupd"
	UpdatesError  string            `json:"updates_error,omitempty"`
	Error         string            `json:"error,omitempty"`
}

type GPU struct {
	Name          string `json:"name"`
	Driver        string `json:"driver,omitempty"`
	DriverVersion string `json:"driver_version,omitempty"`
	DriverDate    string `json:"driver_date,omitempty"`
}

// Ein angebotenes Treiber- oder Firmware-Update
type DriverUpdate struct {
	Name      string `json:"name"`
	Kind      string `json:"kind,omitempty"`      // Windows: Treiberklasse ("Display", "Firmware")
	Current   string `json:"current,omitempty"`   // fwupd: installierte Version
	Available string `json:"available,omitempty"` // fwupd: angebotene Version
}

// Kennzahlen zum Zeitpunkt des Berichts (ab 0.22)
type Stats struct {
	BootTime        int64     `json:"boot_time,omitempty"` // Unix-Sekunden
	LoadAvg         []float64 `json:"load_avg,omitempty"`  // nur Linux
	MemoryAvailable int64     `json:"memory_available,omitempty"`
	DiskTotal       int64     `json:"disk_total,omitempty"` // Wurzel-Dateisystem bzw. Systemlaufwerk
	DiskFree        int64     `json:"disk_free,omitempty"`
	LastLogin       *Login    `json:"last_login,omitempty"`
}

// Letzte Fernanmeldung: SSH, unter Windows auch Remotedesktop
type Login struct {
	User   string `json:"user"`
	Origin string `json:"origin"`
	Method string `json:"method"`         // "ssh" oder "rdp"
	Auth   string `json:"auth,omitempty"` // SSH: publickey, password, …
	At     int64  `json:"at"`
}

var (
	sshAccepted   = regexp.MustCompile(`Accepted (\S+) for (\S+) from (\S+) port`)
	cardDir       = regexp.MustCompile(`^card\d+$`)
	nvidiaVersion = regexp.MustCompile(`Kernel Module\s+(\S+)`)
	gpuVendors    = map[string]string{"8086": "Intel", "10DE": "NVIDIA", "1002": "AMD", "1A03": "ASPEED"}
)

// sshLogin liest "Accepted publickey for user from 192.0.2.10 port 51234 ssh2" (sshd unter Linux und Windows).
func sshLogin(msg string, at int64) *Login {
	m := sshAccepted.FindStringSubmatch(msg)
	if m == nil {
		return nil
	}
	return &Login{User: clip(m[2], 60), Origin: clip(m[3], 60), Method: "ssh", Auth: clip(m[1], 30), At: at}
}

func readText(env Env, path string) string {
	b, _ := env.ReadFile(path)
	return strings.TrimSpace(strings.TrimRight(string(b), "\x00"))
}

func meminfo(text string) map[string]int64 {
	out := map[string]int64{}
	for _, line := range strings.Split(text, "\n") {
		k, v, _ := strings.Cut(line, ":")
		if f := strings.Fields(v); len(f) == 2 && f[1] == "kB" {
			n, _ := strconv.ParseInt(f[0], 10, 64)
			out[k] = n * 1024
		}
	}
	return out
}

func collectHardware(env Env, r *HostReport) {
	collectHardwareWith(env, r, virtualized(env), meminfo(readText(env, "/proc/meminfo")))
}

func collectHardwareWith(env Env, r *HostReport, isVirtual bool, mem map[string]int64) {
	hw := &Hardware{Updates: []DriverUpdate{}, Virtual: isVirtual, CPUFlaws: map[string]string{}}
	r.Hardware = hw
	dmi := func(name string) string { return clip(readText(env, "/sys/class/dmi/id/"+name), 100) }
	hw.Vendor, hw.Model = dmi("sys_vendor"), dmi("product_name")
	if hw.Model == "" { // ARM-Boards wie der Raspberry Pi haben kein DMI, aber einen Gerätebaum
		hw.Model = clip(readText(env, "/proc/device-tree/model"), 100)
	}
	hw.BIOSVendor, hw.BIOSVersion = dmi("bios_vendor"), dmi("bios_version")
	if d, err := time.Parse("01/02/2006", dmi("bios_date")); err == nil {
		hw.BIOSDate = d.Format("2006-01-02")
	}
	if out, err := env.Run("env", "LC_ALL=C", "lscpu"); err == nil { // lscpu übersetzt seine Feldnamen
		for _, line := range strings.Split(string(out), "\n") {
			k, v, _ := strings.Cut(line, ":")
			switch strings.TrimSpace(k) {
			case "Model name":
				if hw.CPU == "" {
					hw.CPU = clip(strings.TrimSpace(v), 100)
				}
			case "CPU(s)":
				hw.CPUThreads, _ = strconv.Atoi(strings.TrimSpace(v))
			}
		}
	}
	hw.MemoryBytes = mem["MemTotal"]
	hw.GPUs = linuxGPUs(env)
	flaws, _ := env.Glob("/sys/devices/system/cpu/vulnerabilities/*")
	for _, p := range flaws[:min(len(flaws), 40)] {
		hw.CPUFlaws[clip(filepath.Base(p), 50)] = clip(readText(env, p), 150)
	}
	fwupdUpdates(env, hw)
}

// Grafikkarten aus /sys/class/drm. Ohne pci.ids gibt es keinen Produktnamen, nur Hersteller und PCI-ID.
func linuxGPUs(env Env) []GPU {
	paths, _ := env.Glob("/sys/class/drm/card*/device/uevent")
	var gpus []GPU
	for _, p := range paths {
		if !cardDir.MatchString(filepath.Base(filepath.Dir(filepath.Dir(p)))) || len(gpus) == 10 {
			continue // card0-HDMI-A-1 ist ein Anschluss der Karte, keine eigene
		}
		kv := map[string]string{}
		for _, line := range strings.Split(readText(env, p), "\n") {
			k, v, _ := strings.Cut(line, "=")
			kv[k] = v
		}
		g := GPU{Name: clip(kv["OF_COMPATIBLE_0"], 100), Driver: clip(kv["DRIVER"], 60)}
		if id := strings.ToUpper(kv["PCI_ID"]); id != "" {
			vendor, _, _ := strings.Cut(id, ":")
			g.Name = strings.TrimSpace(gpuVendors[vendor] + " " + clip(id, 20))
		}
		if g.Driver == "nvidia" { // die übrigen Treiber gehören zum Kernel
			if m := nvidiaVersion.FindStringSubmatch(readText(env, "/proc/driver/nvidia/version")); m != nil {
				g.DriverVersion = clip(m[1], 60)
			}
		}
		gpus = append(gpus, g)
	}
	return gpus
}

// Firmware-Updates über fwupd (LVFS), nur wo es installiert ist. Der Collector hat kein Netz; die Metadaten lädt
// fwupd selbst (fwupd-refresh.timer), daher --no-metadata-check statt einer Rückfrage.
func fwupdUpdates(env Env, hw *Hardware) {
	if !lookPath(env, "fwupdmgr") {
		return
	}
	hw.UpdatesSource = "fwupd"
	out, err := env.Run("fwupdmgr", "get-updates", "--json", "--no-metadata-check")
	var res struct {
		Devices []struct {
			Name     string `json:"Name"`
			Version  string `json:"Version"`
			Releases []struct {
				Version string `json:"Version"`
			} `json:"Releases"`
		} `json:"Devices"`
	}
	if jerr := json.Unmarshal(out, &res); jerr != nil {
		if err != nil && strings.HasSuffix(err.Error(), "exit status 2") {
			return // 2: nichts zu tun, kein Gerät mit Update
		}
		if err == nil {
			err = jerr
		}
		hw.UpdatesError = clip(fmt.Sprintf("fwupdmgr get-updates failed: %v", err), 250)
		return
	}
	for _, d := range res.Devices {
		if len(d.Releases) > 0 && len(hw.Updates) < 100 {
			hw.Updates = append(hw.Updates, DriverUpdate{Name: clip(d.Name, 200), Kind: "Firmware",
				Current: clip(d.Version, 60), Available: clip(d.Releases[0].Version, 60)})
		}
	}
}

func collectStats(env Env, r *HostReport) {
	collectStatsWith(env, r, meminfo(readText(env, "/proc/meminfo")))
}

func collectStatsWith(env Env, r *HostReport, mem map[string]int64) {
	st := &Stats{}
	r.Stats = st
	for _, line := range strings.Split(readText(env, "/proc/stat"), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			st.BootTime, _ = strconv.ParseInt(v, 10, 64)
		}
	}
	if f := strings.Fields(readText(env, "/proc/loadavg")); len(f) >= 3 {
		for _, s := range f[:3] {
			v, _ := strconv.ParseFloat(s, 64)
			st.LoadAvg = append(st.LoadAvg, v)
		}
	}
	st.MemoryAvailable = mem["MemAvailable"]
	if out, err := env.Run("df", "-P", "-B1", "/"); err == nil {
		// letzte Zeile, von hinten gezählt: … Größe Belegt Frei Prozent Einhängepunkt
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if f := strings.Fields(lines[len(lines)-1]); len(lines) > 1 && len(f) >= 6 {
			st.DiskTotal, _ = strconv.ParseInt(f[len(f)-5], 10, 64)
			st.DiskFree, _ = strconv.ParseInt(f[len(f)-3], 10, 64)
		}
	}
	st.LastLogin = journalSSHLogin(env)
}

// Letzte erfolgreiche SSH-Anmeldung aus dem Journal; ohne Journal oder ohne Treffer nil. Nur mit -r zählt -n die
// Treffer von --grep statt der letzten Einträge. sshd-session heißt der Prozess ab OpenSSH 9.8.
func journalSSHLogin(env Env) *Login {
	out, err := env.Run("journalctl", "--no-pager", "-q", "-r", "-n", "1", "-o", "json", "--grep", "^Accepted ",
		"SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session")
	if err != nil {
		return nil
	}
	var e struct {
		Message  string `json:"MESSAGE"`
		Realtime string `json:"__REALTIME_TIMESTAMP"` // Mikrosekunden
	}
	if json.Unmarshal(out, &e) != nil {
		return nil
	}
	us, _ := strconv.ParseInt(e.Realtime, 10, 64)
	return sshLogin(e.Message, us/1_000_000)
}
