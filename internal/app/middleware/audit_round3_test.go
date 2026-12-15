package middleware

import (
	"net/http/httptest"
	"testing"
)

// Download pricing saturates on overflow spans instead of wrapping
// to a cheap seek.
func TestDownloadCostOverflowSaturates(t *testing.T) {
	for _, rangeHeader := range []string{
		"bytes=0-9223372036854775807",
		"bytes=-9223372036854775807",
		"bytes=0-4611686018427387903",
		"bytes=100-9223372036854775807",
	} {
		req := httptest.NewRequest("GET", "/api/download/x", nil)
		req.Header.Set("Range", rangeHeader)
		if got := DownloadCost(req); got != downloadFullCost {
			t.Errorf("DownloadCost(%q) = %d, want full %d", rangeHeader, got, downloadFullCost)
		}
	}
	req := httptest.NewRequest("GET", "/api/download/x", nil)
	req.Header.Set("Range", "bytes=0-1023")
	if got := DownloadCost(req); got != 1 {
		t.Errorf("small range cost = %d, want 1", got)
	}
}
