package ulid

import (
	"testing"
	"time"
)

func TestNew(t *testing.T) {
	at := time.UnixMilli(1734426930123)
	a, b := New(at), New(at)
	if !Valid(a) || a == b {
		t.Fatalf("%s %s", a, b)
	}
	// The first ten characters are the time: 1734426930123 ms.
	if a[:10] != "01JF9YDAYB" {
		t.Errorf("time part %s", a[:10])
	}
	for _, bad := range []string{"", "8ZZZZZZZZZZZZZZZZZZZZZZZZZ", "01jf9ydayb0000000000000000", "01JF9YDAYB000000000000000"} {
		if Valid(bad) {
			t.Errorf("%q valid", bad)
		}
	}
}
