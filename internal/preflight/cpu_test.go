package preflight

import (
	"strings"
	"testing"
	"testing/fstest"
)

func TestCPULimit(t *testing.T) {
	v2 := func(s string) map[string]string { return map[string]string{"cpu.max": s} }
	v1 := func(quota string) map[string]string {
		return map[string]string{"cpu/cpu.cfs_quota_us": quota, "cpu/cpu.cfs_period_us": "100000\n"}
	}
	tests := []struct {
		name  string
		files map[string]string
		want  string // in the warning; "": none
	}{
		{"no limit", v2("max 100000\n"), ""},
		{"no files", nil, ""},
		{"one CPU", v2("100000 100000\n"), ""},
		{"two CPUs", v2("200000 100000\n"), ""},
		{"half a CPU", v2("50000 100000\n"), "only 0.5 of a CPU"},
		{"a twentieth", v2("5000 100000\n"), "only 0.05 of a CPU"},
		{"unreadable", v2("what\n"), ""},
		{"not numbers", v2("a b\n"), ""},
		{"cgroup v1, no limit", v1("-1\n"), ""},
		{"cgroup v1, half a CPU", v1("50000\n"), "only 0.5 of a CPU"},
		{"cgroup v1, no period", map[string]string{"cpu/cpu.cfs_quota_us": "50000\n"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files, ifaces := goodSystem()
			for name, data := range tt.files {
				files["sys/fs/cgroup/"+name] = &fstest.MapFile{Data: []byte(data)}
			}
			p := Run(system(files, ifaces))
			if tt.want == "" {
				if len(p) != 0 {
					t.Errorf("unexpected: %v", p)
				}
				return
			}
			if len(p) != 1 || p[0].Severity != Warning || !strings.Contains(p[0].Message, tt.want) {
				t.Errorf("got %v, want one warning with %q", p, tt.want)
			}
		})
	}
}
