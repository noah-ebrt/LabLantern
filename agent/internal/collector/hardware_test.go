package collector

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

const vulnDir = "/sys/devices/system/cpu/vulnerabilities/"

func hardwareFake() *fake {
	f := newFake()
	f.globs = map[string][]string{}
	f.cmds["systemd-detect-virt"] = result{"none\n", errors.New("exit status 1")}
	dmi := "/sys/class/dmi/id/"
	f.files[dmi+"sys_vendor"], f.files[dmi+"product_name"] = "Example Corp\n", "Mini PC 1\n"
	f.files[dmi+"bios_vendor"], f.files[dmi+"bios_version"], f.files[dmi+"bios_date"] = "Example BIOS\n", "1.07\n", "03/15/2022\n"
	f.cmds["env LC_ALL=C lscpu"] = result{out: "Architecture:            x86_64\n  CPU(s):                  8\n" +
		"  On-line CPU(s) list:   0-7\nVendor ID:               GenuineIntel\n  Model name:            Example CPU N100\n" +
		"NUMA node0 CPU(s):       0-7\n"}
	f.files["/proc/meminfo"] = "MemTotal:        8000000 kB\nMemFree:          100000 kB\nMemAvailable:    6000000 kB\n"
	f.globs["/sys/class/drm/card*/device/uevent"] = []string{"/sys/class/drm/card0/device/uevent",
		"/sys/class/drm/card0-HDMI-A-1/device/uevent", "/sys/class/drm/card1/device/uevent"}
	f.files["/sys/class/drm/card0/device/uevent"] = "DRIVER=i915\nPCI_CLASS=30000\nPCI_ID=8086:46D1\n"
	f.files["/sys/class/drm/card1/device/uevent"] = "DRIVER=nvidia\nPCI_ID=10de:2684\n"
	f.files["/proc/driver/nvidia/version"] = "NVRM version: NVIDIA UNIX x86_64 Kernel Module  550.54.14  Thu Feb 22 01:44:30 UTC 2024\n"
	f.globs[vulnDir+"*"] = []string{vulnDir + "meltdown", vulnDir + "spectre_v2", vulnDir + "gather_data_sampling"}
	f.files[vulnDir+"meltdown"] = "Not affected\n"
	f.files[vulnDir+"spectre_v2"] = "Mitigation: Enhanced / Automatic IBRS\n"
	f.files[vulnDir+"gather_data_sampling"] = "Vulnerable: No microcode\n"
	f.bins["fwupdmgr"] = true
	f.cmds["fwupdmgr get-updates --json --no-metadata-check"] = result{out: `{"Devices":[
		{"Name":"System Firmware","Version":"1.07","Releases":[{"Version":"1.09"},{"Version":"1.08"}]},
		{"Name":"SSD","Version":"2B2QEXM7","Releases":[]}]}`}
	f.files["/proc/stat"] = "cpu  1 2 3\nbtime 1764950400\nprocesses 99\n"
	f.files["/proc/loadavg"] = "0.12 0.10 0.05 1/234 5678\n"
	f.cmds["df -P -B1 /"] = result{out: "Filesystem     1-blocks       Used  Available Capacity Mounted on\n" +
		"/dev/nvme0n1p2 100000000000 40000000000 60000000000      40% /\n"}
	f.cmds["journalctl"] = result{out: `{"__REALTIME_TIMESTAMP":"1764990000123456","MESSAGE":"Accepted publickey for user from 192.0.2.10 port 51234 ssh2: ED25519 SHA256:abc","_HOSTNAME":"host-a"}` + "\n"}
	return f
}

func TestHardwareAndStatsOnLinux(t *testing.T) {
	r := &HostReport{}
	collectHardware(hardwareFake().env(), r)
	collectStats(hardwareFake().env(), r)
	want := &Hardware{Vendor: "Example Corp", Model: "Mini PC 1", BIOSVendor: "Example BIOS", BIOSVersion: "1.07",
		BIOSDate: "2022-03-15", CPU: "Example CPU N100", CPUThreads: 8, MemoryBytes: 8000000 * 1024,
		GPUs: []GPU{{Name: "Intel 8086:46D1", Driver: "i915"}, {Name: "NVIDIA 10DE:2684", Driver: "nvidia", DriverVersion: "550.54.14"}},
		CPUFlaws: map[string]string{"meltdown": "Not affected", "spectre_v2": "Mitigation: Enhanced / Automatic IBRS",
			"gather_data_sampling": "Vulnerable: No microcode"},
		Updates:       []DriverUpdate{{Name: "System Firmware", Kind: "Firmware", Current: "1.07", Available: "1.09"}},
		UpdatesSource: "fwupd"}
	if !reflect.DeepEqual(r.Hardware, want) {
		t.Errorf("hardware =\n%+v\nwant\n%+v", r.Hardware, want)
	}
	stats := &Stats{BootTime: 1764950400, LoadAvg: []float64{0.12, 0.10, 0.05}, MemoryAvailable: 6000000 * 1024,
		DiskTotal: 100000000000, DiskFree: 60000000000,
		LastLogin: &Login{User: "user", Origin: "192.0.2.10", Method: "ssh", Auth: "publickey", At: 1764990000}}
	if !reflect.DeepEqual(r.Stats, stats) {
		t.Errorf("stats = %+v, login %+v", r.Stats, r.Stats.LastLogin)
	}
}

func TestHardwareOnARMBoardWithoutFwupdOrJournal(t *testing.T) {
	f := newFake()
	f.globs = map[string][]string{}
	f.cmds["systemd-detect-virt"] = result{"none\n", errors.New("exit status 1")}
	f.files["/proc/device-tree/model"] = "Raspberry Pi 4 Model B Rev 1.4\x00"
	f.globs["/sys/class/drm/card*/device/uevent"] = []string{"/sys/class/drm/card0/device/uevent"}
	f.files["/sys/class/drm/card0/device/uevent"] = "DRIVER=vc4-drm\nOF_NAME=gpu\nOF_COMPATIBLE_0=brcm,bcm2711-vc5\n"
	r := &HostReport{}
	collectHardware(f.env(), r)
	collectStats(f.env(), r)
	hw := r.Hardware
	if hw.Model != "Raspberry Pi 4 Model B Rev 1.4" || hw.BIOSDate != "" || hw.Virtual {
		t.Errorf("hardware = %+v", hw)
	}
	if len(hw.GPUs) != 1 || hw.GPUs[0] != (GPU{Name: "brcm,bcm2711-vc5", Driver: "vc4-drm"}) {
		t.Errorf("gpus = %+v", hw.GPUs)
	}
	// ohne fwupd: nicht geprüft (keine Quelle), nicht "keine Updates"
	if hw.UpdatesSource != "" || hw.UpdatesError != "" || len(hw.Updates) != 0 {
		t.Errorf("updates = %q %q %+v", hw.UpdatesSource, hw.UpdatesError, hw.Updates)
	}
	if r.Stats.LastLogin != nil || r.Stats.DiskTotal != 0 {
		t.Errorf("stats = %+v", r.Stats)
	}
}

func TestFwupdNothingToDoIsNoError(t *testing.T) {
	f := hardwareFake()
	f.cmds["fwupdmgr get-updates --json --no-metadata-check"] = result{"", errors.New("exit status 2")}
	r := &HostReport{}
	collectHardware(f.env(), r)
	if r.Hardware.UpdatesSource != "fwupd" || r.Hardware.UpdatesError != "" || len(r.Hardware.Updates) != 0 {
		t.Errorf("exit 2: %+v", r.Hardware)
	}
	f.cmds["fwupdmgr get-updates --json --no-metadata-check"] = result{"daemon not running", errors.New("exit status 1")}
	collectHardware(f.env(), r)
	if !strings.Contains(r.Hardware.UpdatesError, "exit status 1") {
		t.Errorf("failure must be an error, got %q", r.Hardware.UpdatesError)
	}
}

func TestSSHLoginNeedsAnAcceptedLine(t *testing.T) {
	if l := sshLogin("sshd: Accepted password for admin from 2001:db8::1 port 50678 ssh2", 5); l == nil ||
		*l != (Login{User: "admin", Origin: "2001:db8::1", Method: "ssh", Auth: "password", At: 5}) {
		t.Errorf("windows sshd line: %+v", l)
	}
	if l := sshLogin("Failed password for root from 192.0.2.10 port 22 ssh2", 5); l != nil {
		t.Errorf("failed login counted: %+v", l)
	}
}
