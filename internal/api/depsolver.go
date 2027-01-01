package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/cinc-project/cinc-server-ng/internal/chefjson"
	"github.com/cinc-project/cinc-server-ng/internal/store"
)

// depsolverTimeout is erchef's default limit on one solve
// (chef_depsolver's DEFAULT_DEPSOLVER_TIMEOUT). Version solving is
// exponential in the worst case, so it needs one.
const depsolverTimeout = 2 * time.Second

// errDepsolverTimeout is a solve that ran out of time.
var errDepsolverTimeout = errors.New("unable to solve dependencies in alotted time")

// errCookbookGone is a cookbook version deleted while it was being considered.
var errCookbookGone = errors.New("cookbook deleted during the solve")

// cookbookDep is one entry of a cookbook's metadata.dependencies.
type cookbookDep struct {
	name       string
	constraint constraint
}

// cookbookReq is one constraint put on a cookbook: by the chosen version of
// another cookbook (from), or by a run list item when from is "".
type cookbookReq struct {
	constraint constraint
	from       string
}

// depSolver picks one version of every cookbook a run list needs, so that each
// satisfies every constraint the others' metadata puts on it. It prefers the
// newest version of each, taking the run list's cookbooks first, in order.
//
// It is a depth-first search that jumps back over choices that played no part
// in a failure: each dead end reports the cookbooks responsible for it, and a
// choice not among them is not retried. Without that, one unsatisfiable
// cookbook near the end of a run list would be rediscovered for every
// combination of versions of the unrelated ones before it.
type depSolver struct {
	ctx      context.Context
	deadline time.Time
	// turn, if set, makes a solve that goes on for long wait for its turn, no
	// longer than until the deadline.
	turn *turn
	// versions holds each cookbook's candidates, newest first.
	versions map[string][]string
	// deps returns the dependencies of one cookbook version.
	deps func(name, version string) ([]cookbookDep, error)

	queue  []string // every cookbook needed, in the order it was first required
	reqs   map[string][]cookbookReq
	chosen map[string]string

	// deadEnd describes the first cookbook found to have no usable version,
	// for the error message.
	deadEnd *depDeadEnd
}

// depDeadEnd is a cookbook no version of which could be used, and the chains of
// choices that constrained it.
type depDeadEnd struct {
	name  string
	paths []string
}

// solve returns the chosen version of every cookbook items needs, or ok false
// when there is no solution.
func (s *depSolver) solve(items []depsolverItem) (chosen map[string]string, ok bool, err error) {
	s.queue, s.reqs, s.chosen, s.deadEnd = nil, map[string][]cookbookReq{}, map[string]string{}, nil
	for _, it := range items {
		var pin constraint
		if it.version != "" {
			pin = parseConstraint("= " + it.version)
		}
		s.require(it.cookbook, cookbookReq{constraint: pin})
	}
	ok, _, err = s.search(0)
	return s.chosen, ok, err
}

func (s *depSolver) require(name string, req cookbookReq) {
	if len(s.reqs[name]) == 0 {
		s.queue = append(s.queue, name)
	}
	s.reqs[name] = append(s.reqs[name], req)
}

// search chooses versions for queue[i:]. On failure it returns the cookbooks
// whose chosen versions together rule out a solution.
func (s *depSolver) search(i int) (ok bool, conflict map[string]bool, err error) {
	if i == len(s.queue) {
		return true, nil, nil
	}
	name := s.queue[i]
	conflict = map[string]bool{}
candidates:
	for _, version := range s.versions[name] {
		if s.turn != nil && s.turn.due() {
			ctx, cancel := context.WithDeadline(s.ctx, s.deadline)
			s.turn.wait(ctx)
			cancel()
		}
		if s.ctx.Err() != nil {
			return false, nil, s.ctx.Err()
		}
		if time.Now().After(s.deadline) {
			return false, nil, errDepsolverTimeout
		}
		parsed := parseVersion(version)
		for _, req := range s.reqs[name] {
			if !req.constraint.allows(parsed) {
				conflict[req.from] = true
				continue candidates
			}
		}
		deps, err := s.deps(name, version)
		if err != nil {
			return false, nil, err
		}
		s.chosen[name] = version
		for _, dep := range deps {
			if v, ok := s.chosen[dep.name]; ok && !dep.constraint.allows(parseVersion(v)) {
				conflict[dep.name] = true
				delete(s.chosen, name)
				continue candidates
			}
		}
		queued := len(s.queue)
		for _, dep := range deps {
			s.require(dep.name, cookbookReq{constraint: dep.constraint, from: name})
		}
		ok, blame, err := s.search(i + 1)
		if ok || err != nil {
			return ok, nil, err
		}
		for _, dep := range deps {
			s.reqs[dep.name] = s.reqs[dep.name][:len(s.reqs[dep.name])-1]
		}
		s.queue = s.queue[:queued]
		delete(s.chosen, name)
		if !blame[name] {
			return false, blame, nil
		}
		for n := range blame {
			conflict[n] = true
		}
	}
	if s.deadEnd == nil {
		s.deadEnd = s.describe(name)
	}
	// Not needing this cookbook at all would be a way out too.
	conflict[s.reqs[name][0].from] = true
	delete(conflict, name)
	delete(conflict, "")
	return false, conflict, nil
}

// maxDeadEndLinks bounds the links describe prints, over all its chains. Each
// of a cookbook's constraints has a chain back to the run list, so a deep and
// wide set of dependencies would otherwise make a message of gigabytes, on no
// clock, for a run list of one item. A real run list's comes nowhere near it.
const maxDeadEndLinks = 1000

// describe records how name came to be constrained, as dep_selector prints it:
// "(foo = 1.2.3) -> (bar > 2.0.0)" for each constraint. Once the chains hold
// maxDeadEndLinks links between them, the rest are left out.
func (s *depSolver) describe(name string) *depDeadEnd {
	end := &depDeadEnd{name: name}
	left := maxDeadEndLinks
	for _, req := range s.reqs[name] {
		links := []string{constraintString(name, req.constraint)}
		for from := req.from; from != "" && len(links) <= left; from = s.reqs[from][0].from {
			links = append(links, "("+from+" = "+s.chosen[from]+")")
		}
		if len(links) > left {
			break
		}
		left -= len(links)
		slices.Reverse(links)
		end.paths = append(end.paths, strings.Join(links, " -> "))
	}
	return end
}

// constraintString prints a constraint on a cookbook as dep_selector does.
func constraintString(name string, c constraint) string {
	if c.ver.String() == "" {
		return "(" + name + " >= 0.0.0)"
	}
	return "(" + name + " " + c.String() + ")"
}

// manifestLoader reads the cookbook versions a solve looks at, each once. The
// time it takes is not the solver's, so it is given back to the deadline. Only
// reading does not make a solve long, though: decoding keeps a CPU busy.
type manifestLoader struct {
	org    *store.Org
	solver *depSolver
	raw    map[string][]byte
	parsed map[string][]cookbookDep
}

func (l *manifestLoader) deps(name, version string) ([]cookbookDep, error) {
	key := cookbookKey(name, version)
	if deps, ok := l.parsed[key]; ok {
		return deps, nil
	}
	start := time.Now()
	defer func() { l.solver.deadline = l.solver.deadline.Add(time.Since(start)) }()
	raw, ok, err := l.org.Get("cookbooks", key)
	l.solver.turn.began = l.solver.turn.began.Add(time.Since(start))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("%w: %s", errCookbookGone, name)
	}
	m, err := chefjson.DecodeObject(raw)
	if err != nil {
		return nil, err
	}
	var deps []cookbookDep
	for dep, c := range manifestDependencies(m) {
		text, _ := c.(string)
		deps = append(deps, cookbookDep{dep, parseConstraint(text)})
	}
	// Map order would make the choice between equal solutions random.
	slices.SortFunc(deps, func(a, b cookbookDep) int { return strings.Compare(a.name, b.name) })
	l.raw[key], l.parsed[key] = raw, deps
	return deps, nil
}

// solveRunList solves items over the versions available in org. When there is
// no solution it returns the failure to answer with instead.
func (a *API) solveRunList(ctx context.Context, org *store.Org, available map[string][]string, items []depsolverItem) (map[string][]byte, any, error) {
	s := &depSolver{ctx: ctx, deadline: time.Now().Add(a.solveTimeout), versions: available, turn: a.solves.start()}
	defer s.turn.end()
	l := &manifestLoader{org: org, solver: s, raw: map[string][]byte{}, parsed: map[string][]cookbookDep{}}
	s.deps = l.deps
	chosen, ok, err := s.solve(items)
	if err != nil {
		return nil, nil, err
	}
	if ok {
		out := map[string][]byte{}
		for name, version := range chosen {
			out[name] = l.raw[cookbookKey(name, version)]
		}
		return out, nil, nil
	}
	// dep_selector adds the run list's items one at a time and reports the
	// first that cannot be met along with those before it.
	n := 1
	for ; n < len(items); n++ {
		_, ok, err := s.solve(items[:n])
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			break
		}
	}
	if n == len(items) {
		// Only the whole list fails: solve it again for its dead end.
		if _, _, err := s.solve(items); err != nil {
			return nil, nil, err
		}
	}
	return nil, noSolution(items[n-1], s.deadEnd, available, l), nil
}

// depsolverNoSolution is the error detail of a run list whose dependencies
// cannot all be met (depselector.rb's NoSolutionExists).
type depsolverNoSolution struct {
	Message                  string   `json:"message"`
	UnsatisfiableRunListItem string   `json:"unsatisfiable_run_list_item"`
	NonExistentCookbooks     []string `json:"non_existent_cookbooks"`
	MostConstrainedCookbooks []string `json:"most_constrained_cookbooks"`
}

func noSolution(item depsolverItem, end *depDeadEnd, available map[string][]string, l *manifestLoader) depsolverNoSolution {
	out := depsolverNoSolution{
		UnsatisfiableRunListItem: item.solutionConstraint(),
		NonExistentCookbooks:     []string{},
		MostConstrainedCookbooks: []string{},
	}
	missing := ""
	if versions := available[end.name]; len(versions) == 0 {
		missing = ", which does not exist,"
		out.NonExistentCookbooks = append(out.NonExistentCookbooks, end.name)
	} else if deps, err := l.deps(end.name, versions[0]); err == nil {
		cs := make([]string, len(deps))
		for i, d := range deps {
			cs[i] = constraintString(d.name, d.constraint)
		}
		out.MostConstrainedCookbooks = append(out.MostConstrainedCookbooks,
			end.name+" = "+versions[0]+" -> ["+strings.Join(cs, ", ")+"]")
	}
	out.Message = "Unable to satisfy constraints on package " + end.name + missing +
		" due to solution constraint " + out.UnsatisfiableRunListItem +
		". Solution constraints that may result in a constraint on " + end.name +
		": [" + strings.Join(end.paths, ", ") + "]"
	return out
}

// minimalManifest drops the metadata a client does not need to run, which can
// be most of a manifest (chef_cookbook_version:minimal_cookbook_ejson).
func minimalManifest(raw []byte) []byte {
	tree, err := chefjson.Parse(raw)
	if err != nil {
		return raw
	}
	obj, ok := tree.(*chefjson.Object)
	if !ok {
		return raw
	}
	v, _ := obj.Get("metadata")
	md, ok := v.(*chefjson.Object)
	if !ok {
		return raw
	}
	md.Members = slices.DeleteFunc(md.Members, func(m chefjson.Member) bool {
		return m.Name == "attributes" || m.Name == "long_description"
	})
	return chefjson.Marshal(tree)
}
