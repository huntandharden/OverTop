package gpuproc

import "testing"

func TestParseEngine(t *testing.T) {
	pid, eng, ok := ParseEngine("pid_1234_luid_0x00000000_0x0000A1B2_phys_0_eng_3_engtype_VideoDecode")
	if !ok || pid != 1234 || eng != "VideoDecode" {
		t.Fatalf("got %d %q %v", pid, eng, ok)
	}
	for _, bad := range []string{"", "pid_x_engtype_3D", "pid_0_engtype_3D", "luid_1_engtype_3D", "pid_5_phys_0", "pid_5_engtype_"} {
		if _, _, ok := ParseEngine(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestAggregate(t *testing.T) {
	eng := []Instance{
		{"pid_10_luid_0_phys_0_eng_0_engtype_3D", 30},
		{"pid_10_luid_0_phys_0_eng_1_engtype_3D", 20},
		{"pid_10_luid_0_phys_0_eng_2_engtype_Copy", 5},
		{"pid_20_luid_0_phys_0_eng_0_engtype_Compute", 70},
		{"garbage", 99},
	}
	ded := []Instance{{"pid_10_luid_0_phys_0", 1 << 20}, {"pid_30_luid_0_phys_0", 4096}}
	got := Aggregate(eng, ded, []Instance{{"pid_20_luid_0_phys_0", 7}})
	if len(got) != 3 {
		t.Fatalf("len %d: %+v", len(got), got)
	}
	if got[0].PID != 20 || got[0].Engine != "Compute" || got[0].SharedBytes != 7 {
		t.Errorf("first: %+v", got[0])
	}
	if got[1].PID != 10 || got[1].Percent != 50 || got[1].Engine != "3D" || got[1].DedicatedBytes != 1<<20 {
		t.Errorf("second: %+v", got[1])
	}
	if got[2].PID != 30 || got[2].Percent != 0 {
		t.Errorf("third: %+v", got[2])
	}
}

func TestAggregateCapsAt100(t *testing.T) {
	got := Aggregate([]Instance{{"pid_1_engtype_3D", 80}, {"pid_1_engtype_3D", 80}}, nil, nil)
	if got[0].Percent != 100 {
		t.Fatal(got[0].Percent)
	}
}
