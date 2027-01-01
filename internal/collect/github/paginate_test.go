package github

import "testing"

func TestNextLink(t *testing.T) {
	t.Parallel()
	h := `<https://api.github.com/orgs/examplecorp/repos?page=2>; rel="next", <https://api.github.com/orgs/examplecorp/repos?page=3>; rel="last"`
	if got := nextLink(h); got != "https://api.github.com/orgs/examplecorp/repos?page=2" {
		t.Fatalf("next = %q", got)
	}
	if got := nextLink(""); got != "" {
		t.Fatalf("empty = %q", got)
	}
}
