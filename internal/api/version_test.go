package api

import (
	"fmt"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func satisfiesConstraint(version, constraint string) bool {
	return parseConstraint(constraint).allows(parseVersion(version))
}

func compareVersions(a, b string) int { return parseVersion(a).compare(parseVersion(b)) }

// textConstraint is how constraints were evaluated when both sides were parsed
// for every comparison, which parsing them once must not change.
func textConstraint(version, constraint string) bool {
	compare := func(a, b string) int {
		as, bs := strings.Split(a, "."), strings.Split(b, ".")
		for i := 0; i < len(as) || i < len(bs); i++ {
			av, bv := "0", "0"
			if i < len(as) {
				av = as[i]
			}
			if i < len(bs) {
				bv = bs[i]
			}
			if av == bv {
				continue
			}
			an, aerr := strconv.Atoi(av)
			bn, berr := strconv.Atoi(bv)
			if aerr != nil || berr != nil {
				return strings.Compare(av, bv)
			}
			if an != bn {
				if an < bn {
					return -1
				}
				return 1
			}
		}
		return 0
	}
	constraint = strings.TrimSpace(constraint)
	if constraint == "" {
		return true
	}
	op, ver := splitConstraint(constraint)
	cmp := compare(version, ver)
	switch op {
	case "!=":
		return cmp != 0
	case ">":
		return cmp > 0
	case "<":
		return cmp < 0
	case ">=":
		return cmp >= 0
	case "<=":
		return cmp <= 0
	case "~>":
		parts := strings.Split(ver, ".")
		if len(parts) > 1 {
			parts = parts[:len(parts)-1]
		}
		n, _ := strconv.Atoi(parts[len(parts)-1])
		parts[len(parts)-1] = strconv.Itoa(n + 1)
		return cmp >= 0 && compare(version, strings.Join(parts, ".")) < 0
	}
	return cmp == 0
}

func TestParsedConstraintsDecideAsText(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	segments := []string{"0", "1", "2", "9", "10", "11", "", "alpha", "1-rc", "9223372036854775806", "99999999999999999999"}
	version := func() string {
		v := make([]string, 1+rng.Intn(4))
		for i := range v {
			v[i] = segments[rng.Intn(len(segments))]
		}
		return strings.Join(v, ".")
	}
	ops := []string{"", "= ", "== ", "!= ", "< ", "> ", "<= ", ">= ", "~> ", "~>", ">=  "}
	allowed := 0
	const rounds = 200_000
	for range rounds {
		v, c := version(), ops[rng.Intn(len(ops))]+version()
		want := textConstraint(v, c)
		if got := satisfiesConstraint(v, c); got != want {
			t.Fatalf("%q against %q = %v, want %v", v, c, got, want)
		}
		if want {
			allowed++
		}
	}
	if allowed < rounds/10 || allowed > rounds*9/10 {
		t.Fatalf("%d of %d allowed: too lopsided to test both outcomes", allowed, rounds)
	}
}

// erchef accepts a version with any number of leading zeros, so one constraint
// can be as long as a request. Evaluating it must not take longer for that:
// a megabyte of them, read again for each version, took a request 15 seconds.
func TestConstraintCostIsIndependentOfPadding(t *testing.T) {
	zeros := strings.Repeat("0", 1_000_000)
	c := parseConstraint("~> " + zeros + "1." + zeros + "2")
	if got := c.String(); got != "~> 1.2" {
		t.Errorf("the constraint keeps its zeros: %.40q", got)
	}
	for v, want := range map[string]bool{"1.2.0": true, "1.9.0": true, "1.1.9": false, "2.0.0": false} {
		if got := c.allows(parseVersion(v)); got != want {
			t.Errorf("%s allowed = %v, want %v", v, got, want)
		}
	}
}

// The same through the routes that evaluate constraints, where the answers are
// those of the constraint without its zeros.
func TestPaddedConstraints(t *testing.T) {
	srv, st := newTestAPI(t)
	org, _, _ := st.Org("acme")
	for i := range 300 {
		v := fmt.Sprintf("1.0.%d", i)
		mustPut(t, org, "cookbooks", "foo/"+v, manifestDoc("foo", v, ""))
	}
	zeros := strings.Repeat("0", 1_000_000)
	base := srv.URL + "/organizations/acme"
	for name, pad := range map[string]string{"plain": "", "padded": zeros} {
		if resp, body := do(t, "POST", base+"/environments", `{"name":"`+name+`","cookbook_versions":{"foo":"< `+pad+`1.0.7"}}`); resp.StatusCode != http.StatusCreated {
			t.Fatalf("create = %d %.200s", resp.StatusCode, body)
		}
		dep := strings.Replace(manifestDoc(name, "1.0.0", ""), `"metadata":{`, `"metadata":{"dependencies":{"foo":"< `+pad+`1.0.5"},`, 1)
		if resp, body := do(t, "PUT", base+"/cookbooks/"+name+"/1.0.0", dep); resp.StatusCode != http.StatusCreated {
			t.Fatalf("upload = %d %.200s", resp.StatusCode, body)
		}
	}
	for _, path := range []string{"/cookbooks?num_versions=all", "/cookbooks/foo", "/recipes"} {
		_, plain := do(t, "GET", base+"/environments/plain"+path, "")
		if _, padded := do(t, "GET", base+"/environments/padded"+path, ""); padded != plain {
			t.Errorf("GET %s answers differently with leading zeros:\n%.300s\n%.300s", path, padded, plain)
		}
	}
	for _, env := range []string{"plain", "padded"} {
		_, body := do(t, "POST", base+"/environments/"+env+"/cookbook_versions", `{"run_list":["`+env+`"]}`)
		if !strings.Contains(body, `"foo-1.0.4"`) {
			t.Errorf("%s solved to %.300s, want foo 1.0.4", env, body)
		}
		// A failure quotes the constraint, without its zeros.
		resp, body := do(t, "POST", base+"/environments/"+env+"/cookbook_versions", `{"run_list":["`+env+`","foo@1.0.6"]}`)
		if resp.StatusCode != http.StatusPreconditionFailed || len(body) > 2000 {
			t.Errorf("%s with no solution = %d, %d bytes", env, resp.StatusCode, len(body))
		}
	}
}

func BenchmarkEnvironmentCookbooks(b *testing.B) {
	versions := make([]string, 2000)
	for i := range versions {
		versions[i] = fmt.Sprintf("1.%d.%d", i%50, i)
	}
	for _, pad := range []int{0, 100_000} {
		c := "~> " + strings.Repeat("0", pad) + "1.20"
		b.Run(fmt.Sprintf("pad/%d", pad), func(b *testing.B) {
			for b.Loop() {
				parsed := parseConstraint(c)
				for _, v := range versions {
					parsed.allows(parseVersion(v))
				}
			}
		})
	}
}
