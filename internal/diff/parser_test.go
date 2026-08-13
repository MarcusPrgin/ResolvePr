package diff

import (
	"reflect"
	"testing"
)

// GitHub: "The line just below the '@@' line is position 1, the next line is
// position 2, and so on." The patch string begins at the first @@ header, so a
// line's position equals its 0-based index in the patch.
func TestParsePositionsMatchGitHubSemantics(t *testing.T) {
	patch := "@@ -1,4 +1,5 @@\n line1\n line2\n-old\n+new\n line3"
	//        idx 0            1       2       3     4      5

	h := Parse(patch)

	// "-old" is deleted, so "+new" occupies new-file line 3 (after line1, line2).
	if want := []int{3}; !reflect.DeepEqual(h.AddedLines, want) {
		t.Fatalf("AddedLines = %v, want %v", h.AddedLines, want)
	}
	// "+new" sits at index 4 in the patch → diff position 4.
	if got, want := h.DiffPositions[3], 4; got != want {
		t.Fatalf("DiffPositions[3] = %d, want %d", got, want)
	}
}

func TestParseMultipleHunks(t *testing.T) {
	// Subsequent hunk headers still consume a position — GitHub's counter
	// "continues to increase through lines of whitespace and additional hunks".
	patch := "@@ -1,2 +1,3 @@\n a\n+b\n@@ -10,2 +11,3 @@\n c\n+d"
	//        idx 0           1    2   3                 4    5

	h := Parse(patch)

	if want := []int{2, 12}; !reflect.DeepEqual(h.AddedLines, want) {
		t.Fatalf("AddedLines = %v, want %v", h.AddedLines, want)
	}
	if got, want := h.DiffPositions[2], 2; got != want {
		t.Errorf("DiffPositions[2] = %d, want %d", got, want)
	}
	if got, want := h.DiffPositions[12], 5; got != want {
		t.Errorf("DiffPositions[12] = %d, want %d", got, want)
	}
}

func TestParseNoNewlineMarkerDoesNotShiftLines(t *testing.T) {
	// A "\ No newline at end of file" marker is metadata, not file content —
	// counting it as a context line shifts every following line number.
	patch := "@@ -1,2 +1,2 @@\n a\n-b\n\\ No newline at end of file\n+c"

	h := Parse(patch)

	if want := []int{2}; !reflect.DeepEqual(h.AddedLines, want) {
		t.Fatalf("AddedLines = %v, want %v", h.AddedLines, want)
	}
}

func TestParseEmptyPatch(t *testing.T) {
	h := Parse("")
	if len(h.AddedLines) != 0 {
		t.Errorf("AddedLines = %v, want empty", h.AddedLines)
	}
	if h.DiffPositions == nil {
		t.Error("DiffPositions must be non-nil so callers can index it safely")
	}
}
