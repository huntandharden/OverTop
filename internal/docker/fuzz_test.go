package docker

import "testing"

func FuzzDemuxDockerLogStream(f *testing.F) {
	f.Add([]byte{1, 0, 0, 0, 0, 0, 0, 3, 'a', 'b', '\n'})
	f.Add([]byte{1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte("plain tty log line\n"))
	f.Fuzz(func(t *testing.T, b []byte) { DemuxDockerLogStream(b) })
}
