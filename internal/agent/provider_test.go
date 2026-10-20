package agent

import "testing"

func TestSetModelKeepsImplicitFastTierInSync(t *testing.T) {
	p := &Provider{model: "old-model", fastModel: "old-model"}
	p.SetModel("new-model")

	if p.GetModel() != "new-model" {
		t.Fatalf("primary model not switched: %q", p.GetModel())
	}
	if p.fastModel != "new-model" {
		t.Fatalf("implicit fast tier must follow the primary model, got %q", p.fastModel)
	}
	if p.HasFast() {
		t.Fatal("HasFast must stay false when no distinct fast tier was configured")
	}
}

func TestSetModelPreservesExplicitFastTier(t *testing.T) {
	p := &Provider{model: "old-model", fastModel: "cheap-model", fastExplicit: true}
	p.SetModel("new-model")

	if p.GetModel() != "new-model" {
		t.Fatalf("primary model not switched: %q", p.GetModel())
	}
	if p.fastModel != "cheap-model" {
		t.Fatalf("explicit fast tier must be preserved, got %q", p.fastModel)
	}
	if !p.HasFast() {
		t.Fatal("HasFast must remain true with an explicit fast tier")
	}
}

func TestSetModelIgnoresBlankInput(t *testing.T) {
	p := &Provider{model: "keep-me", fastModel: "keep-me"}
	p.SetModel("   ")
	if p.GetModel() != "keep-me" || p.fastModel != "keep-me" {
		t.Fatalf("blank SetModel must be a no-op, got %q/%q", p.GetModel(), p.fastModel)
	}
}
