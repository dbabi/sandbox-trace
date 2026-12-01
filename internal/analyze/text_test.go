package analyze

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dbabi/sandbox-trace/internal/capture"
)

func realReport(t *testing.T) *Report {
	t.Helper()
	c, err := capture.Load("testdata/runc-true.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	return Analyze(c)
}

func text(r *Report, o TextOptions) string {
	var b strings.Builder
	r.WriteText(&b, o)
	return b.String()
}

// section returns the lines after the line that starts with title, up to
// the next empty line.
func section(t *testing.T, out, title string) []string {
	t.Helper()
	lines := strings.Split(out, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, title) {
			end := slices.Index(lines[i+1:], "")
			return lines[i+1 : i+1+end]
		}
	}
	t.Fatalf("no section %q in:\n%s", title, out)
	return nil
}

// TestWriteTextGolden: testdata/runc-true.txt is the output of
// `sandbox-trace analyze internal/analyze/testdata/runc-true.json.gz`,
// without the "analyzed by" part of line 2, which names the binary's build.
func TestWriteTextGolden(t *testing.T) {
	want, err := os.ReadFile("testdata/runc-true.txt")
	if err != nil {
		t.Fatal(err)
	}
	got := text(realReport(t), TextOptions{})
	if got == string(want) {
		return
	}
	g, w := strings.Split(got, "\n"), strings.Split(string(want), "\n")
	i := 0
	for i < len(g) && i < len(w) && g[i] == w[i] {
		i++
	}
	t.Errorf("line %d differs from testdata/runc-true.txt\n got: %q\nwant: %q",
		i+1, g[min(i, len(g)-1)], w[min(i, len(w)-1)])
}

func TestWriteTextLimits(t *testing.T) {
	r := realReport(t)
	out := text(r, TextOptions{Top: 2, Timeline: 2})
	for _, tb := range []struct {
		title string
		rows  []Row
	}{
		{"where the wall time went", r.ByKind},
		{"where the time to the first exec in new pidns went", r.ReadyByKind},
		{"top items on the critical path", r.ByDetail},
		{"critical path by process", r.ByProcess},
	} {
		if len(tb.rows) <= 2 {
			t.Fatalf("%s: %d rows; the test needs more than 2", tb.title, len(tb.rows))
		}
		sec := section(t, out, tb.title)
		if len(sec) != 3 || strings.HasPrefix(sec[0], "  ...") || strings.HasPrefix(sec[1], "  ...") ||
			!strings.HasPrefix(sec[2], "  ...") || !strings.HasSuffix(sec[2], fmt.Sprintf("(%d more)", len(tb.rows)-2)) {
			t.Errorf("%s: want 2 rows and a (%d more) row, got %q", tb.title, len(tb.rows)-2, sec)
		}
	}
	if len(r.Timeline) <= 2 {
		t.Fatalf("timeline: %d marks; the test needs more than 2", len(r.Timeline))
	}
	sec := section(t, out, "timeline")
	if len(sec) != 3 || !strings.HasPrefix(sec[0], "  +") || !strings.HasPrefix(sec[1], "  +") ||
		sec[2] != fmt.Sprintf("  ... %d more (see --json)", len(r.Timeline)-2) {
		t.Errorf("timeline: want 2 marks and a %d more line, got %q", len(r.Timeline)-2, sec)
	}
}

func TestWriteTextWarnings(t *testing.T) {
	r := &Report{
		Command:  []string{"true"},
		Attached: []string{"sched"},
		Missing:  map[string]string{"dns": "attach failed", "block": "disabled by -hooks", "syscalls": "disabled by -hooks"},
		Lost:     3,
	}
	var got []string
	for _, l := range strings.Split(text(r, TextOptions{}), "\n") {
		if strings.HasPrefix(l, "warning:") {
			got = append(got, l)
		}
	}
	want := []string{
		"warning: block hooks not attached (disabled by -hooks); that time shows up elsewhere",
		"warning: dns hooks not attached (attach failed); that time shows up elsewhere",
		"warning: syscalls hooks not attached (disabled by -hooks); that time shows up elsewhere",
		"warning: 3 events lost; the capture does not say on which threads: lost context switches show as unknown, other lost records can leave a wrong cause",
	}
	if !slices.Equal(got, want) {
		t.Errorf("warnings\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestWriteTextNotTraced: a run -notrace report has no events and no hooks.
func TestWriteTextNotTraced(t *testing.T) {
	r := &Report{Command: []string{"runc", "run", "x"}, Kernel: "7.0.0-38-generic", Arch: "arm64", ExitCode: new(int), Build: "v1.0.0", BPFSHA256: "ab12", WallNS: 17411000}
	want := "sandbox-trace: runc run x  (exit 0, kernel 7.0.0-38-generic/arm64)\n" +
		"recorded by sandbox-trace v1.0.0   bpf sha256 ab12\n" +
		"wall 17.41 ms   (not traced)\n"
	if got := text(r, TextOptions{}); got != want {
		t.Errorf("got\n%q\nwant\n%q", got, want)
	}
}

func TestTextHelpers(t *testing.T) {
	for _, c := range []struct {
		b    uint64
		want string
	}{{1023, "1023 B"}, {1024, "1.0 KiB"}, {1 << 20, "1.0 MiB"}, {1 << 30, "1.0 GiB"}} {
		if got := bytesStr(c.b); got != c.want {
			t.Errorf("bytesStr(%d) = %q, want %q", c.b, got, c.want)
		}
	}
	for _, c := range []struct {
		pct  float64
		hash int
	}{{-5, 0}, {2.4, 0}, {2.5, 1}, {50, 10}, {150, 20}} {
		if got := bar(c.pct); got != strings.Repeat("#", c.hash) {
			t.Errorf("bar(%v) = %q, want %d #", c.pct, got, c.hash)
		}
	}
	if got := spark([]uint64{0, 1, 50, 100, 200}, 100); got != " .+@@" {
		t.Errorf("spark = %q, want %q", got, " .+@@")
	}
	if got := spark([]uint64{5, 5}, 0); got != "  " {
		t.Errorf("spark with scale 0 = %q, want two spaces", got)
	}
	s48, s49 := strings.Repeat("x", 48), strings.Repeat("x", 49)
	if got := trunc(s48, 48); got != s48 {
		t.Errorf("trunc of 48 bytes = %q, want it unchanged", got)
	}
	if got := trunc(s49, 48); got != s49[:45]+"..." {
		t.Errorf("trunc of 49 bytes = %q, want 45 bytes and ...", got)
	}
	// 25 runes, but 50 bytes: trunc counts bytes.
	if e := strings.Repeat("é", 25); trunc(e, 48) != e[:45]+"..." {
		t.Errorf("trunc of %q = %q, want its first 45 bytes and ...", e, trunc(e, 48))
	}
}
