package app

import (
	"context"
	"github.com/obelisk-project/obelisk/internal/config"
	"github.com/obelisk-project/obelisk/internal/core"
	"github.com/obelisk-project/obelisk/internal/core/singbox"
	"github.com/obelisk-project/obelisk/internal/model"
	"github.com/obelisk-project/obelisk/internal/routing"
	"github.com/obelisk-project/obelisk/internal/subs"
	"path/filepath"
	"testing"
)

func TestProviderScope(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Options{ConfigPath: filepath.Join(dir, "config.json"), ConfigDir: dir, CoreDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	a.plan = &core.Plan{}
	for _, id := range []string{"a", "b"} {
		a.cfg.Subscriptions = append(a.cfg.Subscriptions, config.Subscription{ID: id, Name: "same", Enabled: true, ImportRules: true})
		a.plan.Assignments = append(a.plan.Assignments, core.Assignment{Tag: id, Node: &model.Node{Source: id}})
		a.providerRules[id] = &subs.ProviderRules{
			Entries:  []routing.Entry{{Kind: routing.KindDomainSuffix, Value: id + ".example", Action: routing.ActionProxy, Enabled: true}},
			RuleSets: []singbox.RuleSet{{Tag: id}},
		}
	}
	check := func(want string) {
		t.Helper()
		entries, sets := a.providerRouting()
		if want == "" {
			if len(entries)+len(sets) != 0 {
				t.Fatal("unexpected provider rules")
			}
			return
		}
		if len(entries) != 1 || entries[0].Value != want+".example" || len(sets) != 1 || sets[0].Tag != want {
			t.Fatalf("want %s, got %v %v", want, entries, sets)
		}
		cfg, err := a.routingConfig()
		if err != nil || len(cfg.RuleSets) != 1 || cfg.RuleSets[0].Tag != want {
			t.Fatalf("compiled sets: %v %v", cfg.RuleSets, err)
		}
		for _, id := range []string{"a", "b"} {
			d, _, err := a.TestRoute("www."+id+".example", "")
			if err != nil || (d.Matched != nil) != (want == id) {
				t.Fatalf("route %s: %v %v", id, d, err)
			}
		}
	}
	check("")
	a.autoNode = "b"
	check("b")
	a.autoNode = "a"
	check("a")
	for _, id := range []string{"b", "a", ""} {
		if err := a.SelectNode(context.Background(), id); err != nil {
			t.Fatal(err)
		}
		check(id)
	}
	a.cfg.Settings.SelectedNode = "missing"
	check("")
	a.cfg.Settings.SelectedNode = "b"
	a.cfg.Subscriptions[1].ImportRules = false
	check("")
	a.cfg.Subscriptions[1].ImportRules = true
	a.cfg.Subscriptions[1].Enabled = false
	check("")
	a.cfg.Subscriptions[1].Enabled = true
	delete(a.providerRules, "b")
	check("")
}
