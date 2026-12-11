package api

import (
	"net/http"
	"os"
	"runtime"
	"runtime/metrics"
)

// Runtime is the core's own resource use. "piavpn status" shows it, and the
// soak test watches it for leaks.
type Runtime struct {
	Goroutines int    `json:"goroutines"`
	HeapBytes  uint64 `json:"heap_bytes"` // live heap objects
	OpenFiles  int    `json:"open_files"` // file descriptors; -1 if unknown
}

// ReadRuntime reads the core's resource use. It does not stop the world,
// unlike runtime.ReadMemStats.
func ReadRuntime() Runtime {
	r := Runtime{Goroutines: runtime.NumGoroutine(), OpenFiles: -1}
	heap := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(heap)
	if heap[0].Value.Kind() == metrics.KindUint64 {
		r.HeapBytes = heap[0].Value.Uint64()
	}
	if fds, err := os.ReadDir("/proc/self/fd"); err == nil {
		r.OpenFiles = len(fds) - 1 // less the one ReadDir holds open
	}
	return r
}

func (s *Server) runtimeStats(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, ReadRuntime())
}
